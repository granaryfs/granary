// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

mod selector;

use super::*;
use crate::backend::tests::{ScriptedListStore, page, s3_list_xml};
use crate::backend::{CreateOutcome, build_create_client, classify_create, create_once};
use object_store::aws::{AmazonS3Builder, Checksum, S3ConditionalPut};
use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpErrorKind, HttpRequest, HttpResponse,
    HttpResponseBody, HttpService,
};
use object_store::memory::InMemory;
use object_store::{
    ClientOptions, CopyOptions, Extensions, GetOptions, GetResult, ListResult, MultipartUpload,
    ObjectMeta, PutMultipartOptions, PutOptions, PutPayload, PutResult, RetryConfig,
};
use std::cell::Cell;
use std::error::Error as _;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

type RecordedRequests = std::sync::Arc<Mutex<Vec<(Path, &'static str)>>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    OverwriteTaken,
    AcceptTaken,
    BothCreate,
    NeitherCreate,
    SerialNumbered,
    HoldNumbered,
    ReplaceNumberedAfterRead,
    WrongNumberedRevision,
    WrongNumberedWinner,
    NumberedRead(ReplaceSetup),
    OversizeNumberedRead,
    WrongNumberedSize,
    ShortNumberedSize,
    HoldNumberedRead,
    LateNumberedRead,
    ExhaustNumberedDeadline,
    ReplayNumbered,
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

    /// Maps keys to the earlier write whose object the fault replays.
    fn alias(&self, path: &Path) -> Option<Path> {
        if self.fault == Fault::ReplayNumbered {
            return Some(
                Path::from("tests/data")
                    .join(NUMBERED_RUN)
                    .join(path.filename().unwrap()),
            );
        }
        (self.fault == Fault::AliasRounds
            && path
                .filename()
                .is_some_and(|name| name.starts_with("create-race-")))
        .then(|| path.parent().unwrap().join("create-race-0"))
    }
}

#[derive(Debug, Clone, Copy)]
enum PutAnswer {
    Status(reqwest::StatusCode),
    Unreadable(reqwest::StatusCode),
    Transport(HttpErrorKind),
    Acknowledged(Option<&'static str>, Option<&'static str>),
    Accepted,
}

#[derive(Debug, Clone)]
struct ConflictResponse {
    first: PutAnswer,
    next: PutAnswer,
    calls: Arc<AtomicUsize>,
    create_only: bool,
    metadata: Option<(reqwest::StatusCode, Arc<AtomicUsize>)>,
    session: Option<Arc<AtomicUsize>>,
}

impl ConflictResponse {
    /// Repeats a status for the legacy create and replace checks.
    fn status(status: reqwest::StatusCode) -> Self {
        Self {
            first: PutAnswer::Status(status),
            next: PutAnswer::Status(status),
            calls: Arc::default(),
            create_only: false,
            metadata: None,
            session: None,
        }
    }

    /// Configures an S3 adapter whose requests are answered by this fixture.
    fn builder(&self) -> AmazonS3Builder {
        AmazonS3Builder::new()
            .with_http_connector(self.clone())
            .with_bucket_name("scratch")
            .with_skip_signature(true)
    }

    /// Returns the error from an S3 conditional PUT through an in-process HTTP service.
    async fn put(path: &Path, mode: PutMode) -> object_store::Result<PutResult> {
        Self::status(reqwest::StatusCode::CONFLICT)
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
        self.builder()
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
    /// Routes S3 calls to the scripted answers.
    fn connect(&self, _: &ClientOptions) -> object_store::Result<HttpClient> {
        Ok(HttpClient::new(self.clone()))
    }
}

impl HttpService for ConflictResponse {
    /// Records credential fetches and conditional PUTs before returning scripted answers.
    fn call<'a, 'f>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send + 'f>>
    where
        'a: 'f,
        Self: 'f,
    {
        if request.uri().host() == Some("169.254.170.2") {
            assert_eq!(request.method(), reqwest::Method::GET);
            assert_eq!(request.uri().path(), "/credentials");
            let (status, calls) = self.metadata.as_ref().unwrap();
            calls.fetch_add(1, Ordering::Relaxed);
            let body = br#"{"AccessKeyId":"synthetic","SecretAccessKey":"synthetic","Token":"fixture","Expiration":"2099-01-01T00:00:00Z"}"#;
            let mut response = HttpResponse::new(body.to_vec().into());
            *response.status_mut() = *status;
            return Box::pin(std::future::ready(Ok(response)));
        }
        if let Some(sessions) = &self.session {
            assert!(request.headers().contains_key("authorization"));
            if request.method() == reqwest::Method::GET {
                assert_eq!(request.uri().query(), Some("session"));
                sessions.fetch_add(1, Ordering::Relaxed);
                let body = concat!(
                    "<CreateSessionOutput><Credentials>",
                    "<AccessKeyId>synthetic</AccessKeyId><SecretAccessKey>synthetic</SecretAccessKey>",
                    "<SessionToken>fixture</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>",
                    "</Credentials></CreateSessionOutput>"
                );
                return Box::pin(std::future::ready(Ok(HttpResponse::new(
                    body.as_bytes().to_vec().into(),
                ))));
            }
            assert_eq!(request.headers()["x-amz-s3session-token"], "fixture");
            assert_eq!(request.uri().query(), None);
        }
        assert_eq!(request.method(), reqwest::Method::PUT);
        if self.metadata.is_some() {
            assert_eq!(request.headers()["x-amz-security-token"], "fixture");
            assert!(request.headers().contains_key("authorization"));
        }
        assert!(
            request.headers().contains_key("if-match")
                || request.headers().contains_key("if-none-match")
        );
        if self.create_only {
            assert_eq!(
                request.uri().path_and_query().unwrap().as_str(),
                "/scratch/tests/key"
            );
            assert_eq!(request.headers()["if-none-match"], "*");
            assert!(!request.headers().contains_key("if-match"));
            assert_eq!(request.body().content_length(), b"fixture".len());
            assert_eq!(
                request.headers()["x-amz-checksum-sha256"],
                "8W0F7GspJI0sYa2x6SY/eOT3us4blVAUotF4cs/kBk0="
            );
        }
        let answer = match self.calls.fetch_add(1, Ordering::Relaxed) {
            0 => self.first,
            _ => self.next,
        };
        let mut response = HttpResponse::new(Vec::new().into());
        match answer {
            PutAnswer::Status(status) => *response.status_mut() = status,
            PutAnswer::Unreadable(status) => {
                *response.status_mut() = status;
                *response.body_mut() = vec![0xff].into();
            }
            PutAnswer::Transport(kind) => {
                let source = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
                return Box::pin(std::future::ready(Err(HttpError::new(kind, source))));
            }
            PutAnswer::Acknowledged(tag, version) => {
                if let Some(tag) = tag {
                    response.headers_mut().insert("etag", tag.parse().unwrap());
                }
                if let Some(version) = version {
                    response
                        .headers_mut()
                        .insert("x-amz-version-id", version.parse().unwrap());
                }
            }
            PutAnswer::Accepted => {
                *response.status_mut() = reqwest::StatusCode::ACCEPTED;
                response
                    .headers_mut()
                    .insert("etag", "\"pending\"".parse().unwrap());
            }
        }
        Box::pin(std::future::ready(Ok(response)))
    }
}

/// Serves numbered scratch requests through the in-memory and XML fixtures.
#[derive(Clone, Debug)]
struct NumberedHttpService {
    store: Arc<FaultStore>,
    list_prefix: Option<Path>,
    requests: RecordedRequests,
}

impl NumberedHttpService {
    /// Answers the two newest lookups and the one-page scan for a three-key destination.
    fn list(&self, request: &HttpRequest) -> HttpResponse {
        let target = self.list_prefix.as_ref().expect("LIST on the first handle");
        assert_eq!(request.method(), reqwest::Method::GET);
        let url = reqwest::Url::parse(&request.uri().to_string()).unwrap();
        let query: BTreeMap<_, _> = url.query_pairs().collect();
        assert_eq!(query["list-type"], "2");
        assert!(!query.contains_key("continuation-token"));
        assert!(!query.contains_key("delimiter"));
        let scratch = Path::parse(query["prefix"].strip_suffix('/').unwrap()).unwrap();
        assert_eq!(scratch.parent().as_ref(), Some(target));
        self.requests
            .lock()
            .unwrap()
            .push((scratch.clone(), "list"));
        let keys =
            [NUMBERED_LAST, NUMBERED_RACE, NUMBERED_SEED].map(|name| scratch.clone().join(name));
        let keys = keys.each_ref().map(Path::as_ref);
        let xml = match query["max-keys"].as_ref() {
            "1" => s3_list_xml(&keys[..1], &[], true, Some("next")),
            "3" => s3_list_xml(&keys, &[], false, None),
            size => panic!("unexpected listing size {size}"),
        };
        HttpResponse::new(xml.into_bytes().into())
    }
}

impl HttpConnector for NumberedHttpService {
    fn connect(&self, _: &ClientOptions) -> object_store::Result<HttpClient> {
        Ok(HttpClient::new(self.clone()))
    }
}

impl HttpService for NumberedHttpService {
    /// Translates S3 calls into fixture requests without opening a socket.
    fn call<'a, 'f>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send + 'f>>
    where
        'a: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            if request.uri().path() == "/scratch" {
                return Ok(self.list(&request));
            }
            let path = Path::from_url_path(request.uri().path().strip_prefix("/scratch/").unwrap())
                .unwrap();
            let mut response = HttpResponse::new(Vec::new().into());
            match *request.method() {
                reqwest::Method::PUT => {
                    self.requests.lock().unwrap().push((path.clone(), "create"));
                    assert_eq!(request.headers()["if-none-match"], "*");
                    let body = HttpResponseBody::new(request.into_body()).bytes().await?;
                    match self
                        .store
                        .put_opts(&path, body.into(), PutMode::Create.into())
                        .await
                    {
                        Ok(result) => {
                            response
                                .headers_mut()
                                .insert("etag", result.e_tag.unwrap().parse().unwrap());
                        }
                        Err(StoreError::AlreadyExists { .. }) => {
                            *response.status_mut() = reqwest::StatusCode::PRECONDITION_FAILED;
                        }
                        Err(error) => panic!("{error}"),
                    }
                }
                reqwest::Method::GET => {
                    self.requests.lock().unwrap().push((path.clone(), "read"));
                    assert!(!request.headers().contains_key("range"));
                    let result = self.store.get(&path).await.unwrap();
                    let headers = response.headers_mut();
                    headers.insert("etag", result.meta.e_tag.as_ref().unwrap().parse().unwrap());
                    headers.insert("content-length", result.meta.size.into());
                    headers.insert(
                        "last-modified",
                        "Thu, 01 Jan 2026 00:00:00 GMT".parse().unwrap(),
                    );
                    *response.body_mut() = result.bytes().await.unwrap().into();
                }
                _ => panic!("unexpected request method {}", request.method()),
            }
            Ok(response)
        })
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
            let numbered_race =
                name.len() == 16 && name.starts_with("ffffffff") && name != NUMBERED_SEED;
            let create_race = name.starts_with("create-race-") || numbered_race;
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
            if numbered_race && self.fault == Fault::HoldNumbered {
                return std::future::pending().await;
            }
            if race && !repeat && !serial_retry && self.fault != Fault::SerialNumbered {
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
            let alias = if self.fault == Fault::ReplayNumbered {
                None
            } else {
                self.alias(path)
            };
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
                (PutMode::Create, Fault::CommitAndDeny, _)
                    if matches!(name, "create" | "create-retry" | NUMBERED_SEED)
                        || numbered_race =>
                {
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
                    name,
                ) if (name == "create" || name == NUMBERED_SEED) && exists.is_none() => {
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
                (PutMode::Create, Fault::CommitAfterDelete | Fault::CommitBetweenReads, name)
                    if (name == "create-race-0" || numbered_race)
                        && !self.replaced.swap(true, Ordering::Relaxed) =>
                {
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
                (PutMode::Create, Fault::BothCreate | Fault::AcceptStale, _) if create_race => {
                    // AcceptStale also breaks the race to check which failure is reported first.
                    opts.mode = PutMode::Overwrite;
                }
                (PutMode::Create, Fault::NeitherCreate, _) if create_race => {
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
                (PutMode::Create, Fault::WrongNumberedWinner, _)
                    if numbered_race && exists.is_some() =>
                {
                    // Report the true winner's validator even after saving the loser's body.
                    let tag = exists.unwrap().e_tag.unwrap();
                    self.stale.put(path, tag.into()).await?;
                    opts.mode = PutMode::Overwrite;
                    self.inner.put_opts(path, payload, opts).await?;
                    return Err(taken());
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
            match self.fault {
                Fault::HoldNumberedRead if path.filename() == Some(NUMBERED_RACE) => {
                    return std::future::pending().await;
                }
                Fault::LateNumberedRead => tokio::task::yield_now().await,
                _ => {}
            }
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
            if path.filename() == Some(NUMBERED_RACE) {
                match self.fault {
                    Fault::NumberedRead(ReplaceSetup::Missing) => {
                        return Err(StoreError::NotFound {
                            path: path.to_string(),
                            source: "second handle cannot read the object".into(),
                        });
                    }
                    Fault::NumberedRead(ReplaceSetup::ChangedBody)
                    | Fault::OversizeNumberedRead => {
                        let body: &'static [u8] = if self.fault == Fault::OversizeNumberedRead {
                            &[b'x'; 65]
                        } else {
                            b"changed"
                        };
                        self.stale.put(path, PutPayload::from_static(body)).await?;
                        let changed = self.stale.get(path).await?;
                        result.meta.size = changed.meta.size;
                        result.range = changed.range;
                        result.payload = changed.payload;
                    }
                    Fault::WrongNumberedSize => result.meta.size += 1,
                    Fault::ShortNumberedSize => result.meta.size -= 1,
                    Fault::ExhaustNumberedDeadline => {
                        // Allow this answer's deadline guard, then expire before the next send.
                        EXPIRE_AFTER_CONFLICT.with(|reads| reads.set(Some(1)));
                    }
                    Fault::ReplaceNumberedAfterRead => {
                        self.inner
                            .put(path, PutPayload::from_static(b"foreign"))
                            .await?;
                    }
                    Fault::WrongNumberedRevision => result.meta.e_tag = Some("foreign".to_owned()),
                    Fault::WrongNumberedWinner => {
                        let tag = self.stale.get(path).await?.bytes().await?;
                        result.meta.e_tag = Some(String::from_utf8(tag.to_vec()).unwrap());
                    }
                    _ => {}
                }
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
            let conflict = ConflictResponse::status(reqwest::StatusCode::CONFLICT)
                .put_with_status(&path, mode.clone(), max_retries)
                .await
                .unwrap_err();
            assert!(is_s3_conflict(&conflict), "{conflict:?}");
            let refused = ConflictResponse::status(reqwest::StatusCode::PRECONDITION_FAILED)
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

/// Issues a classified create through the S3 adapter and counts its HTTP calls.
async fn scripted_create(first: PutAnswer) -> (CreateOutcome, usize) {
    let fixture = ConflictResponse {
        first,
        next: PutAnswer::Status(reqwest::StatusCode::PRECONDITION_FAILED),
        calls: Arc::default(),
        create_only: true,
        metadata: None,
        session: None,
    };
    let client = build_create_client(
        fixture.builder().with_checksum_algorithm(Checksum::SHA256),
        fixture.clone(),
    )
    .unwrap();
    let result = create_once(
        &client,
        &Path::from("tests/key"),
        PutPayload::from_static(b"fixture"),
    )
    .await;
    (result, fixture.calls.load(Ordering::Relaxed))
}

#[tokio::test(start_paused = true)]
async fn create_once_requires_http_200_even_with_a_revision() {
    let (result, calls) = scripted_create(PutAnswer::Accepted).await;
    assert_eq!(calls, 1);
    assert!(matches!(result, CreateOutcome::Unknown(_)), "{result:?}");
}

/// An address that does not end in the key must fail before the transport sees an object PUT.
#[tokio::test(start_paused = true)]
async fn create_once_refuses_mismatched_request_addresses() {
    use reqwest::StatusCode;

    let fixture = ConflictResponse::status(StatusCode::PRECONDITION_FAILED);
    for (builder, keys) in [
        (
            fixture.builder().with_bucket_name("scratch/fixed?"),
            &["first", "second", "fixed", "scratch/fixed", "ixed"][..],
        ),
        (
            fixture
                .builder()
                .with_endpoint("https://fixture.invalid/fixed?"),
            &["fixed"],
        ),
    ] {
        let client = build_create_client(builder, fixture.clone()).expect("adapter must build");
        for key in keys {
            let result =
                create_once(&client, &Path::parse(key).unwrap(), PutPayload::default()).await;
            assert_eq!(
                fixture.calls.load(Ordering::Relaxed),
                0,
                "{key}: {result:?}"
            );
            assert!(
                matches!(result, CreateOutcome::Failed(_)),
                "{key}: {result:?}"
            );
        }
    }
}

/// Checks the query and the segment boundary on requests that the adapter did not build.
#[tokio::test(start_paused = true)]
async fn create_service_checks_query_and_key_boundary() {
    use crate::backend::{CreateHttpService, CreateRequest};
    use reqwest::{Method, StatusCode};
    use std::sync::OnceLock;

    let fixture = ConflictResponse::status(StatusCode::PRECONDITION_FAILED);
    let transport = CreateHttpService(HttpClient::new(fixture.clone()));
    for (target, key) in [
        ("https://fixture.invalid/scratch/key?", "key"),
        ("https://fixture.invalid/scratch/not-key", "key"),
        ("https://fixture.invalid/scratch%2Fkey", "key"),
        ("https://fixture.invalid/first%2Fsecond", "first/second"),
    ] {
        let create = Arc::new(CreateRequest {
            path: Path::from(key),
            reply: OnceLock::new(),
        });
        let mut request = HttpRequest::new(PutPayload::default().into());
        *request.method_mut() = Method::PUT;
        *request.uri_mut() = target.parse().unwrap();
        request
            .headers_mut()
            .insert("if-none-match", "*".parse().unwrap());
        request.extensions_mut().insert(Arc::clone(&create));
        let result = transport.call(request).await;
        assert_eq!(
            fixture.calls.load(Ordering::Relaxed),
            0,
            "{target}: {result:?}"
        );
        assert!(
            matches!(create.reply.get(), Some(Err(()))),
            "{target}: {result:?}"
        );
    }
}

/// Path-style, virtual-hosted and deferred addresses can carry percent-encoded keys.
#[tokio::test(start_paused = true)]
async fn create_once_sends_encoded_keys_in_supported_address_styles() {
    use reqwest::StatusCode;

    let fixture = ConflictResponse::status(StatusCode::PRECONDITION_FAILED);
    for builder in [
        fixture
            .builder()
            .with_endpoint("https://fixture.invalid/gateway//v1"),
        fixture
            .builder()
            .with_virtual_hosted_style_request(true)
            .with_endpoint("https://scratch.fixture.invalid/prefix"),
        fixture
            .builder()
            .with_url("https://scratch.s3.us-west-2.amazonaws.com"),
        fixture
            .builder()
            .with_virtual_hosted_style_request(true)
            .with_endpoint("https://access-123.s3-accesspoint.us-west-2.amazonaws.com"),
    ] {
        let before = fixture.calls.load(Ordering::Relaxed);
        let client = build_create_client(builder, fixture.clone()).unwrap();
        let path = Path::parse("tests/a %#?é").unwrap();
        let result = create_once(&client, &path, PutPayload::default()).await;
        assert_eq!(
            fixture.calls.load(Ordering::Relaxed),
            before + 1,
            "{result:?}"
        );
        assert!(matches!(result, CreateOutcome::Occupied), "{result:?}");
    }
}

/// S3 Express fetches a session separately and sends its token in a query-free PUT.
#[tokio::test(start_paused = true)]
async fn create_once_sends_signed_s3_express_put() {
    let sessions = Arc::new(AtomicUsize::new(0));
    let fixture = ConflictResponse {
        session: Some(Arc::clone(&sessions)),
        ..ConflictResponse::status(reqwest::StatusCode::PRECONDITION_FAILED)
    };
    let builder = fixture
        .builder()
        .with_bucket_name("scratch--use1-az1--x-s3")
        .with_s3_express(true)
        .with_skip_signature(false)
        .with_access_key_id("synthetic")
        .with_secret_access_key("synthetic");
    let client = build_create_client(builder, fixture.clone()).unwrap();
    let path = Path::parse("tests/a %#?é").unwrap();
    let result = create_once(&client, &path, PutPayload::default()).await;
    assert_eq!(sessions.load(Ordering::Relaxed), 1);
    assert_eq!(fixture.calls.load(Ordering::Relaxed), 1);
    assert!(matches!(result, CreateOutcome::Occupied), "{result:?}");
}

/// The key limit is in bytes and a rejected key never reaches the transport.
#[tokio::test(start_paused = true)]
async fn create_once_checks_path_length_before_dispatch() {
    let fixture = ConflictResponse::status(reqwest::StatusCode::PRECONDITION_FAILED);
    let prefix = "https://fixture.invalid/";
    let endpoint = format!("{prefix}{}", "p".repeat(16_384));
    let builder = fixture.builder().with_endpoint(endpoint);
    let client = build_create_client(builder, fixture.clone()).unwrap();
    let key = "é".repeat(512);
    for path in [Path::default(), Path::parse(format!("{key}a")).unwrap()] {
        let result = create_once(&client, &path, PutPayload::default()).await;
        assert!(matches!(result, CreateOutcome::Failed(_)), "{result:?}");
        assert_eq!(fixture.calls.load(Ordering::Relaxed), 0);
    }
    let result = create_once(&client, &Path::parse(key).unwrap(), PutPayload::default()).await;
    assert!(matches!(result, CreateOutcome::Occupied), "{result:?}");
    assert_eq!(fixture.calls.load(Ordering::Relaxed), 1);
}

/// The metadata reply cannot supply the status of the conditional object PUT.
#[tokio::test(start_paused = true)]
async fn create_once_records_only_the_object_status() {
    use object_store::aws::AmazonS3ConfigKey::ContainerCredentialsRelativeUri;
    use reqwest::StatusCode;

    for status in [
        StatusCode::OK,
        StatusCode::CONFLICT,
        StatusCode::PRECONDITION_FAILED,
    ] {
        let fetches = Arc::new(AtomicUsize::new(0));
        let fixture = ConflictResponse {
            metadata: Some((status, Arc::clone(&fetches))),
            ..ConflictResponse::status(StatusCode::PRECONDITION_FAILED)
        };
        let builder = fixture
            .builder()
            .with_skip_signature(false)
            .with_config(ContainerCredentialsRelativeUri, "/credentials");
        let client = build_create_client(builder, fixture.clone()).unwrap();
        let result = create_once(&client, &Path::from("tests/key"), PutPayload::default()).await;
        assert_eq!(fetches.load(Ordering::Relaxed), 1);
        assert_eq!(
            fixture.calls.load(Ordering::Relaxed),
            usize::from(status == StatusCode::OK)
        );
        assert!(
            match status {
                StatusCode::OK => matches!(result, CreateOutcome::Occupied),
                _ => matches!(result, CreateOutcome::Unknown(_)),
            },
            "{status}: {result:?}"
        );
    }
}

#[derive(Debug)]
struct RefusedCredentials;

impl object_store::CredentialProvider for RefusedCredentials {
    type Credential = object_store::aws::AwsCredential;

    /// Reports a credential failure with the same variant the adapter uses for HTTP 412.
    fn get_credential<'a, 'f>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = object_store::Result<Arc<Self::Credential>>> + Send + 'f>>
    where
        'a: 'f,
        Self: 'f,
    {
        Box::pin(std::future::ready(Err(StoreError::Precondition {
            path: "credentials".into(),
            source: "credentials unavailable".into(),
        })))
    }
}

#[tokio::test(start_paused = true)]
async fn create_once_does_not_infer_occupancy_from_credentials() {
    let fixture = ConflictResponse::status(reqwest::StatusCode::OK);
    let builder = fixture
        .builder()
        .with_skip_signature(false)
        .with_credentials(Arc::new(RefusedCredentials));
    let client = build_create_client(builder, fixture.clone()).unwrap();
    let result = create_once(
        &client,
        &Path::from("tests/key"),
        PutPayload::from_static(b"fixture"),
    )
    .await;
    assert_eq!(fixture.calls.load(Ordering::Relaxed), 0);
    assert!(matches!(result, CreateOutcome::Unknown(_)), "{result:?}");
}

/// A retry would hide the first answer behind the scripted 412.
#[tokio::test(start_paused = true)]
async fn create_once_never_resends_retryable_statuses() {
    use reqwest::StatusCode;

    let mut repeats = Vec::new();
    for status in [
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::REQUEST_TIMEOUT,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let (result, calls) = scripted_create(PutAnswer::Status(status)).await;
        if calls != 1 || !matches!(result, CreateOutcome::Unknown(StoreError::Generic { .. })) {
            repeats.push((status, calls, result));
        }
    }
    assert!(
        repeats.is_empty(),
        "expected one call and unknown delivery: {repeats:?}"
    );
}

/// S3 conflict, occupancy, denial and malformed acknowledgement carry distinct evidence.
#[tokio::test(start_paused = true)]
async fn create_once_classifies_s3_statuses() {
    use reqwest::StatusCode;

    let (conflict, calls) = scripted_create(PutAnswer::Status(StatusCode::CONFLICT)).await;
    assert_eq!(calls, 1);
    assert!(
        matches!(
            conflict,
            CreateOutcome::Conflict(StoreError::AlreadyExists { .. })
        ),
        "{conflict:?}"
    );
    let (occupied, calls) =
        scripted_create(PutAnswer::Status(StatusCode::PRECONDITION_FAILED)).await;
    assert_eq!(calls, 1);
    assert!(matches!(occupied, CreateOutcome::Occupied), "{occupied:?}");
    let (denied, calls) = scripted_create(PutAnswer::Status(StatusCode::FORBIDDEN)).await;
    assert_eq!(calls, 1);
    assert!(
        matches!(
            denied,
            CreateOutcome::Failed(StoreError::PermissionDenied { .. })
        ),
        "{denied:?}"
    );
    for status in [StatusCode::NOT_MODIFIED, StatusCode::OK] {
        let (result, calls) = scripted_create(PutAnswer::Status(status)).await;
        assert_eq!(calls, 1);
        assert!(
            matches!(result, CreateOutcome::Unknown(_)),
            "{status}: {result:?}"
        );
    }
}

/// A recorded refusal survives a body that the S3 adapter cannot decode.
#[tokio::test(start_paused = true)]
async fn create_once_classifies_unreadable_refusals_by_status() {
    use reqwest::StatusCode;

    for status in [
        StatusCode::CONFLICT,
        StatusCode::PRECONDITION_FAILED,
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::NOT_FOUND,
        StatusCode::BAD_REQUEST,
    ] {
        let (result, calls) = scripted_create(PutAnswer::Unreadable(status)).await;
        assert_eq!(calls, 1);
        assert!(
            match status {
                StatusCode::CONFLICT => matches!(result, CreateOutcome::Conflict(_)),
                StatusCode::PRECONDITION_FAILED => matches!(result, CreateOutcome::Occupied),
                StatusCode::BAD_REQUEST => matches!(result, CreateOutcome::Unknown(_)),
                _ => matches!(result, CreateOutcome::Failed(_)),
            },
            "{status}: {result:?}"
        );
    }
}

/// Acknowledgement requires at least one nonempty revision field.
#[tokio::test(start_paused = true)]
async fn create_once_requires_nonempty_revision() {
    for (tag, version, expected) in [
        (Some(""), None, None),
        (Some(""), Some(""), None),
        (None, None, None),
        (Some("\"etag\""), None, Some((Some("\"etag\""), None))),
        (Some("\"etag\""), Some(""), Some((Some("\"etag\""), None))),
        (Some(""), Some("v1"), Some((None, Some("v1")))),
        (None, Some("v1"), None),
        (
            Some("\"etag\""),
            Some("v1"),
            Some((Some("\"etag\""), Some("v1"))),
        ),
    ] {
        let (result, calls) = scripted_create(PutAnswer::Acknowledged(tag, version)).await;
        assert_eq!(calls, 1);
        match (expected, result) {
            (None, CreateOutcome::Unknown(_)) => {}
            (Some(expected), CreateOutcome::Created(revision)) => {
                assert_eq!(
                    (revision.e_tag.as_deref(), revision.version.as_deref()),
                    expected
                );
            }
            (expected, result) => {
                panic!("{tag:?}, {version:?}: expected {expected:?}, got {result:?}")
            }
        }
    }
}

/// Only connector evidence can show a create never reached a usable connection.
#[tokio::test(start_paused = true)]
async fn create_once_distinguishes_unopened_connection_from_lost_reply() {
    let (result, calls) = scripted_create(PutAnswer::Transport(HttpErrorKind::Connect)).await;
    assert_eq!(calls, 1);
    assert!(
        matches!(result, CreateOutcome::Unopened(StoreError::Generic { .. })),
        "{result:?}"
    );
    for kind in [
        HttpErrorKind::Request,
        HttpErrorKind::Interrupted,
        HttpErrorKind::Timeout,
    ] {
        let (result, calls) = scripted_create(PutAnswer::Transport(kind)).await;
        assert_eq!(calls, 1);
        assert!(
            matches!(result, CreateOutcome::Unknown(StoreError::Generic { .. })),
            "{kind:?}: {result:?}"
        );
    }
}

/// A recorded object reply precludes an unopened connection even with a connect error.
#[test]
fn create_once_requires_no_status_for_unopened() {
    for status in [None, Some(reqwest::StatusCode::INTERNAL_SERVER_ERROR)] {
        let result = classify_create(status, Err(connect_error()));
        assert!(
            matches!(
                (status, &result),
                (None, CreateOutcome::Unopened(_)) | (Some(_), CreateOutcome::Unknown(_))
            ),
            "{status:?}: {result:?}"
        );
    }
    let error = StoreError::PermissionDenied {
        path: "key".into(),
        source: "permission denied".into(),
    };
    let result = classify_create(None, Err(error));
    assert!(matches!(
        result,
        CreateOutcome::Failed(StoreError::PermissionDenied { .. })
    ));
}

/// An occupied result requires the adapter to have refused the create.
#[test]
fn create_classification_requires_error_for_occupied() {
    let result = classify_create(
        Some(reqwest::StatusCode::PRECONDITION_FAILED),
        Ok(PutResult {
            e_tag: Some("tag".into()),
            version: None,
            extensions: Extensions::default(),
        }),
    );
    assert!(matches!(result, CreateOutcome::Unknown(_)), "{result:?}");
}

/// Both classifiers inspect only the first HTTP error among the first 16 generic causes.
#[test]
fn store_error_keeps_http_error_chain_boundaries() {
    let path = Path::from("tests/key");
    for (depth, expected_connect) in [(1, true), (16, true), (17, false)] {
        let [probe, create] = std::array::from_fn(|_| {
            let mut error = connect_error();
            for _ in 1..depth {
                error = StoreError::Generic {
                    store: "fixture",
                    source: Box::new(error),
                };
            }
            error
        });
        let result = classify_create(None, Err(create));
        assert!(
            matches!(
                (expected_connect, &result),
                (true, CreateOutcome::Unopened(_)) | (false, CreateOutcome::Unknown(_))
            ),
            "classify_create at depth {depth}: {result:?}"
        );
        let error = store_error("create", &path, probe);
        assert_eq!(
            matches!(
                error,
                ConditionError::Connect {
                    attempt_count: 1,
                    ..
                }
            ),
            expected_connect,
            "HTTP error at depth {depth}: {error:?}"
        );
    }

    let [probe, create] = std::array::from_fn(|_| StoreError::Generic {
        store: "fixture",
        source: Box::new(HttpError::new(
            HttpErrorKind::Timeout,
            HttpError::new(
                HttpErrorKind::Connect,
                std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
            ),
        )),
    });
    let result = classify_create(None, Err(create));
    assert!(
        matches!(result, CreateOutcome::Unknown(_)),
        "classify_create: {result:?}"
    );
    let error = store_error("create", &path, probe);
    assert!(matches!(error, ConditionError::Timeout { .. }), "{error:?}");

    let [probe, create] = std::array::from_fn(|_| StoreError::PermissionDenied {
        path: path.to_string(),
        source: Box::new(HttpError::new(
            HttpErrorKind::Connect,
            std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
        )),
    });
    let result = classify_create(None, Err(create));
    assert!(
        matches!(
            result,
            CreateOutcome::Failed(StoreError::PermissionDenied { .. })
        ),
        "classify_create: {result:?}"
    );
    let error = store_error("create", &path, probe);
    assert!(
        matches!(
            error,
            ConditionError::Store {
                source: StoreError::PermissionDenied { .. },
                ..
            }
        ),
        "{error:?}"
    );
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
    let wrong_version = UpdateVersion {
        e_tag: both.e_tag.clone(),
        version: Some("other version".into()),
    };
    assert!(!revision_matches(&both, &wrong_version));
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

const NUMBERED_RUN: &str = "conditions-0123456789abcdef";
const NUMBERED_SEED: &str = "fffffffffffffffe";
const NUMBERED_RACE: &str = "fffffffffffffffd";
const NUMBERED_LIMITS: ProbeLimits = ProbeLimits {
    rounds: 1,
    max_read_bytes: 64,
    page_size: 1,
    max_pages: 2,
    request_timeout: Duration::from_secs(1),
    check_timeout: Duration::from_secs(5),
};

impl NumberedClient for FaultStore {
    fn reader(&self) -> &dyn ObjectStore {
        self
    }

    /// Sends one fixture PUT and exposes its classified reply.
    async fn create(&self, path: &Path, payload: PutPayload) -> CreateOutcome {
        let mut result = self.put_opts(path, payload, PutMode::Create.into()).await;
        if self.fault == Fault::ReplayNumbered
            && let Ok(result) = &mut result
        {
            let meta = self.inner.head(&self.alias(path).unwrap()).await.unwrap();
            result.e_tag = meta.e_tag;
            result.version = meta.version;
        }
        let status = match &result {
            Ok(_) => Some(reqwest::StatusCode::OK),
            Err(error) if is_s3_conflict(error) => Some(reqwest::StatusCode::CONFLICT),
            Err(StoreError::AlreadyExists { .. }) => Some(reqwest::StatusCode::PRECONDITION_FAILED),
            Err(StoreError::PermissionDenied { .. }) => Some(reqwest::StatusCode::FORBIDDEN),
            _ => None,
        };
        classify_create(status, result)
    }
}

impl ScopedStores {
    /// Shares a trace to check the full order across both contenders and cleanup.
    fn numbered(prefix: &str, first: Fault, second: Fault) -> Self {
        let mut stores = Self::new(prefix, first, Fault::Healthy);
        stores.second.fault = second;
        stores.second.requests = stores.first.requests.clone();
        stores.cleanup.requests = stores.first.requests.clone();
        stores
    }

    fn numbered_target(&self) -> NumberedTarget<'_, FaultStore> {
        (&self.first, &self.second, &self.prefix)
    }

    /// Checks the exact request order, using an empty name for the scratch prefix.
    #[track_caller]
    fn assert_numbered_requests(&self, expected: &[(&str, &str)]) {
        let prefix = self.prefix.clone().join(NUMBERED_RUN);
        let expected: Vec<_> = expected
            .iter()
            .map(|&(name, op)| {
                let path = if name.is_empty() {
                    prefix.clone()
                } else {
                    prefix.clone().join(name)
                };
                (path, op)
            })
            .collect();
        assert_eq!(*self.first.requests.lock().unwrap(), expected);
    }

    /// Runs the same check as the controlled entry with a stable scratch run name.
    async fn check_numbered(
        &self,
        pending: &mut BTreeSet<Path>,
    ) -> Result<NumberedProbeReport, ConditionError> {
        check_numbered_targets(
            self.numbered_target(),
            None,
            NUMBERED_LIMITS,
            pending,
            NUMBERED_RUN,
        )
        .await
    }
}

const SEED_REQUESTS: &[(&str, &str)] = &[
    (NUMBERED_SEED, "create"),
    (NUMBERED_SEED, "read"),
    (NUMBERED_SEED, "read"),
];
const RACE_REQUESTS: &[(&str, &str)] = &[
    (NUMBERED_RACE, "create"),
    (NUMBERED_RACE, "create"),
    (NUMBERED_RACE, "read"),
    (NUMBERED_RACE, "read"),
];

const SEED_CREATE: &[(&str, &str)] = &[(NUMBERED_SEED, "create")];
const RACE_CREATES: &[(&str, &str)] = &[(NUMBERED_RACE, "create"), (NUMBERED_RACE, "create")];

/// Checks both independent scratch destinations and records the exact keys kept on each.
#[tokio::test]
async fn numbered_reports_observed_creates_on_both_destinations() {
    let first = ScopedStores::numbered("tests/data", Fault::Healthy, Fault::Healthy);
    let second = ScopedStores::numbered("tests/control", Fault::Healthy, Fault::Healthy);
    let mut pending = BTreeSet::from([Path::from("previous/run/key")]);
    let limits = ProbeLimits {
        rounds: 2,
        max_pages: 3,
        ..NUMBERED_LIMITS
    };
    let report = check_numbered_targets(
        first.numbered_target(),
        Some(second.numbered_target()),
        limits,
        &mut pending,
        NUMBERED_RUN,
    )
    .await
    .unwrap();
    let prefixes = [
        first.prefix.clone().join(NUMBERED_RUN),
        second.prefix.clone().join(NUMBERED_RUN),
    ];
    assert_eq!(report.scratch_prefixes(), &prefixes);
    assert_eq!(report.limits(), &limits);
    let next_race = "fffffffffffffffc";
    let retained: BTreeSet<_> = prefixes
        .iter()
        .flat_map(|prefix| {
            [
                prefix.clone().join(NUMBERED_SEED),
                prefix.clone().join(NUMBERED_RACE),
                prefix.clone().join(next_race),
            ]
        })
        .collect();
    assert_eq!(report.retained(), &retained);
    assert_eq!(
        pending,
        retained
            .into_iter()
            .chain([Path::from("previous/run/key")])
            .collect::<BTreeSet<_>>()
    );
    for stores in [&first, &second] {
        let next: Vec<_> = RACE_REQUESTS
            .iter()
            .map(|&(_, op)| (next_race, op))
            .collect();
        stores.assert_numbered_requests(&[SEED_REQUESTS, RACE_REQUESTS, &next].concat());
        assert_eq!(stores.first.put_count.load(Ordering::Relaxed), 3);
        assert_eq!(stores.second.put_count.load(Ordering::Relaxed), 2);
    }
}

/// Every invalid budget refuses before either destination or ledger changes.
#[tokio::test]
async fn numbered_invalid_limits_issue_no_requests() {
    let first = ScopedStores::numbered("tests/data", Fault::Healthy, Fault::Healthy);
    let second = ScopedStores::numbered("tests/control", Fault::Healthy, Fault::Healthy);
    for (limits, setting) in [
        (
            ProbeLimits {
                rounds: 0,
                ..NUMBERED_LIMITS
            },
            "rounds",
        ),
        (
            ProbeLimits {
                max_read_bytes: 0,
                ..NUMBERED_LIMITS
            },
            "max_read_bytes",
        ),
        (
            ProbeLimits {
                page_size: 0,
                ..NUMBERED_LIMITS
            },
            "page_size",
        ),
        (
            ProbeLimits {
                page_size: LIST_PAGE_MAX_KEYS + 1,
                ..NUMBERED_LIMITS
            },
            "page_size",
        ),
        (
            ProbeLimits {
                max_pages: 0,
                ..NUMBERED_LIMITS
            },
            "max_pages",
        ),
        (
            ProbeLimits {
                max_pages: 1,
                ..NUMBERED_LIMITS
            },
            "max_pages",
        ),
        (
            ProbeLimits {
                request_timeout: Duration::ZERO,
                ..NUMBERED_LIMITS
            },
            "request_timeout",
        ),
        (
            ProbeLimits {
                request_timeout: Duration::from_secs(6),
                ..NUMBERED_LIMITS
            },
            "request_timeout",
        ),
        (
            ProbeLimits {
                check_timeout: Duration::ZERO,
                ..NUMBERED_LIMITS
            },
            "check_timeout",
        ),
        (
            ProbeLimits {
                check_timeout: Duration::MAX,
                ..NUMBERED_LIMITS
            },
            "check_timeout",
        ),
    ] {
        let mut pending = BTreeSet::new();
        let result = check_numbered_targets(
            first.numbered_target(),
            Some(second.numbered_target()),
            limits,
            &mut pending,
            NUMBERED_RUN,
        )
        .await;
        assert!(
            matches!(
                result,
                Err(ConditionError::InvalidScratch { reason, .. }) if reason.starts_with(setting)
            ),
            "{result:?}"
        );
        assert!(!result.unwrap_err().to_string().contains("store"));
        assert!(pending.is_empty());
        first.assert_numbered_requests(&[]);
        second.assert_numbered_requests(&[]);
    }
}

/// A bad route at either position refuses before either destination is used.
#[tokio::test]
async fn numbered_invalid_routes_issue_no_requests() {
    for (first, second, expected) in [
        ("", None, "empty segments"),
        ("tests/data", Some(""), "empty segments"),
        ("", Some("tests/control"), "empty segments"),
        (
            "tests/data",
            Some("tests/data"),
            "numbered scratch prefixes must be disjoint",
        ),
        (
            "tests/data",
            Some("tests/data/nested"),
            "numbered scratch prefixes must be disjoint",
        ),
        (
            "tests/data/nested",
            Some("tests/data"),
            "numbered scratch prefixes must be disjoint",
        ),
        ("tests/data", Some("x".repeat(1024).as_str()), "1024 bytes"),
    ] {
        let first = ScopedStores::numbered(first, Fault::Healthy, Fault::Healthy);
        let second =
            second.map(|prefix| ScopedStores::numbered(prefix, Fault::Healthy, Fault::Healthy));
        let mut pending = BTreeSet::new();
        let result = check_numbered_targets(
            first.numbered_target(),
            second.as_ref().map(ScopedStores::numbered_target),
            NUMBERED_LIMITS,
            &mut pending,
            NUMBERED_RUN,
        )
        .await;
        assert!(
            matches!(result, Err(ConditionError::InvalidScratch { reason, .. }) if reason.contains(expected)),
            "{result:?}"
        );
        let message = result.unwrap_err().to_string();
        assert!(!message.contains("store"));
        assert_eq!(message.trim_end(), message);
        assert!(!message.ends_with(" at"));
        assert!(pending.is_empty());
        first.assert_numbered_requests(&[]);
        if let Some(second) = second {
            second.assert_numbered_requests(&[]);
        }
    }
}

/// Rejects malformed prefixes in either position before any request or ledger change.
#[tokio::test]
async fn numbered_empty_segments_issue_no_requests() {
    let trailing = Path::from("tests/control").join("");
    let interior = trailing.clone().join("nested");
    let data = ScopedStores::numbered("tests/data", Fault::Healthy, Fault::Healthy);
    let mut control = ScopedStores::numbered("unused", Fault::Healthy, Fault::Healthy);
    let previous = BTreeSet::from([Path::from("previous/run/key")]);
    for prefix in [interior, trailing] {
        control.prefix = prefix;
        for (first, second) in [(&data, &control), (&control, &data)] {
            let mut pending = previous.clone();
            let result = check_numbered_targets(
                first.numbered_target(),
                Some(second.numbered_target()),
                NUMBERED_LIMITS,
                &mut pending,
                NUMBERED_RUN,
            )
            .await;
            assert!(
                matches!(result, Err(ConditionError::InvalidScratch { ref path, reason })
                    if path == &control.prefix && reason.contains("empty segment")),
                "{result:?}"
            );
            assert_eq!(pending, previous);
            first.assert_numbered_requests(&[]);
            second.assert_numbered_requests(&[]);
        }
    }
}

/// Checks the first accepted and refused limits with the same seed and race.
#[tokio::test(start_paused = true)]
async fn numbered_limit_boundaries() {
    for (prefix_len, max_read_bytes, diagnostic) in [
        (5, 45, Some("max_read_bytes")),
        (5, 46, None),
        (5, 128, None),
        (5, 129, Some("max_read_bytes")),
        (979, 64, None),
        (980, 64, Some("1024 bytes")),
    ] {
        let stores =
            ScopedStores::numbered(&"x".repeat(prefix_len), Fault::Healthy, Fault::Healthy);
        let limits = ProbeLimits {
            max_read_bytes,
            ..NUMBERED_LIMITS
        };
        let previous = BTreeSet::from([Path::from("previous/run/key")]);
        let mut pending = previous.clone();
        let result = check_numbered_targets(
            stores.numbered_target(),
            None,
            limits,
            &mut pending,
            NUMBERED_RUN,
        )
        .await;
        if let Some(expected) = diagnostic {
            assert!(
                matches!(result, Err(ConditionError::InvalidScratch { reason, .. })
                    if reason.contains(expected)),
                "expected {expected}: {result:?}"
            );
            stores.assert_numbered_requests(&[]);
            assert_eq!(pending, previous);
        } else {
            let report = result.unwrap();
            assert_eq!(report.limits(), &limits);
            assert_eq!(report.retained().len(), 2);
            assert_eq!(
                pending,
                previous.union(report.retained()).cloned().collect()
            );
            stores.assert_numbered_requests(&[SEED_REQUESTS, RACE_REQUESTS].concat());
        }
    }
}

/// Checks the time cap at nanosecond precision before either destination is touched.
#[tokio::test(start_paused = true)]
async fn numbered_timeout_boundaries() {
    let day = Duration::from_hours(24);
    for (check_timeout, accepted) in [(day, true), (day + Duration::from_nanos(1), false)] {
        let first = ScopedStores::numbered("tests/data", Fault::Healthy, Fault::Healthy);
        let second = ScopedStores::numbered("tests/control", Fault::Healthy, Fault::Healthy);
        let limits = ProbeLimits {
            check_timeout,
            request_timeout: check_timeout,
            ..NUMBERED_LIMITS
        };
        let previous = BTreeSet::from([Path::from("previous/run/key")]);
        let mut pending = previous.clone();
        let result = check_numbered_targets(
            first.numbered_target(),
            Some(second.numbered_target()),
            limits,
            &mut pending,
            NUMBERED_RUN,
        )
        .await;
        if accepted {
            let report = result.unwrap();
            assert_eq!(report.limits(), &limits);
            assert_eq!(report.retained().len(), 4);
            for stores in [&first, &second] {
                stores.assert_numbered_requests(&[SEED_REQUESTS, RACE_REQUESTS].concat());
            }
        } else {
            assert!(
                matches!(result, Err(ConditionError::InvalidScratch { reason, .. })
                    if reason.contains("check_timeout")),
                "{result:?}"
            );
            first.assert_numbered_requests(&[]);
            second.assert_numbered_requests(&[]);
            assert_eq!(pending, previous);
        }
    }
}

/// Refuses a deadline that fits the clock with no room for Tokio rounding.
#[tokio::test(start_paused = true)]
async fn numbered_deadline_leaves_room_for_timer_rounding() {
    let start = now();
    let mut remaining = Duration::ZERO;
    for step in (0..64)
        .rev()
        .map(|bit| Duration::from_secs(1 << bit))
        .chain((0..30).rev().map(|bit| Duration::from_nanos(1 << bit)))
    {
        if let Some(next) = remaining.checked_add(step)
            && start.checked_add(next).is_some()
        {
            remaining = next;
        }
    }
    tokio::time::advance(
        remaining
            .checked_sub(NUMBERED_LIMITS.check_timeout)
            .unwrap(),
    )
    .await;
    let stores = ScopedStores::numbered("tests", Fault::Unresponsive, Fault::Healthy);
    let mut pending = BTreeSet::from([Path::from("previous/run/key")]);
    let previous = pending.clone();
    let limits = ProbeLimits {
        request_timeout: NUMBERED_LIMITS.check_timeout,
        ..NUMBERED_LIMITS
    };
    let result = check_numbered_targets(
        stores.numbered_target(),
        None,
        limits,
        &mut pending,
        NUMBERED_RUN,
    )
    .await;
    assert!(
        matches!(result, Err(ConditionError::InvalidScratch { reason, .. })
            if reason.contains("check_timeout")),
        "{result:?}"
    );
    stores.assert_numbered_requests(&[]);
    assert_eq!(pending, previous);
}

/// A replay of the first destination's create revision and reads fails on the second seed.
#[tokio::test]
async fn numbered_refuses_answers_replayed_from_the_first_destination() {
    let first = ScopedStores::numbered("tests/data", Fault::Healthy, Fault::Healthy);
    let mut second = ScopedStores::numbered(
        "tests/control",
        Fault::ReplayNumbered,
        Fault::ReplayNumbered,
    );
    second.first.inner = first.first.inner.clone();
    second.second.inner = first.first.inner.clone();
    let mut pending = BTreeSet::new();
    let result = check_numbered_targets(
        first.numbered_target(),
        Some(second.numbered_target()),
        NUMBERED_LIMITS,
        &mut pending,
        NUMBERED_RUN,
    )
    .await;
    let first_prefix = first.prefix.clone().join(NUMBERED_RUN);
    let second_seed = second.prefix.clone().join(NUMBERED_RUN).join(NUMBERED_SEED);
    assert!(
        matches!(result, Err(ConditionError::Failed {
            condition: "numbered create read-back differs",
            ref path,
        }) if path == &second_seed),
        "{result:?}"
    );
    first.assert_numbered_requests(&[SEED_REQUESTS, RACE_REQUESTS].concat());
    second.assert_numbered_requests(SEED_REQUESTS);
    assert_eq!(
        pending,
        BTreeSet::from([
            first_prefix.clone().join(NUMBERED_SEED),
            first_prefix.join(NUMBERED_RACE),
            second_seed,
        ])
    );
}

/// A seed acknowledgment without a revision stops before any read and keeps the key.
#[tokio::test]
async fn numbered_refuses_missing_create_revisions() {
    for fault in [Fault::MissingPutRevision, Fault::EmptyPutEtag] {
        let stores = ScopedStores::numbered("tests", fault, Fault::Healthy);
        let mut pending = BTreeSet::new();
        let result = stores.check_numbered(&mut pending).await;
        let seed = stores.prefix.clone().join(NUMBERED_RUN).join(NUMBERED_SEED);
        assert!(
            matches!(result, Err(ConditionError::Store { operation: CONFIRM_CREATE, ref path, .. })
                if path == &seed),
            "{fault:?}: {result:?}"
        );
        stores.assert_numbered_requests(SEED_CREATE);
        assert_eq!(pending, BTreeSet::from([seed]));
    }
}

/// Checks the same numbered race trace and retained keys for each refused observation.
async fn assert_numbered_race_refusal(
    first: Fault,
    second: Fault,
    diagnostic: &str,
    read_back: bool,
) {
    let stores = ScopedStores::numbered("tests", first, second);
    let mut pending = BTreeSet::new();
    let result = stores.check_numbered(&mut pending).await;
    let race = if read_back {
        RACE_REQUESTS
    } else {
        RACE_CREATES
    };
    stores.assert_numbered_requests(&[SEED_REQUESTS, race].concat());
    let error = result.unwrap_err();
    assert!(error.to_string().contains(diagnostic), "{error}");
    let prefix = stores.prefix.clone().join(NUMBERED_RUN);
    assert_eq!(
        pending,
        BTreeSet::from([
            prefix.clone().join(NUMBERED_SEED),
            prefix.join(NUMBERED_RACE)
        ])
    );
}

#[tokio::test]
async fn numbered_refuses_two_winners() {
    assert_numbered_race_refusal(
        Fault::BothCreate,
        Fault::BothCreate,
        "both creates were acknowledged",
        false,
    )
    .await;
}

#[tokio::test]
async fn numbered_refuses_no_winner() {
    assert_numbered_race_refusal(
        Fault::NeitherCreate,
        Fault::NeitherCreate,
        "both creates reported occupancy",
        false,
    )
    .await;
}

#[tokio::test]
async fn numbered_refuses_no_overlap() {
    assert_numbered_race_refusal(
        Fault::SerialNumbered,
        Fault::SerialNumbered,
        "racing creates did not overlap",
        false,
    )
    .await;
}

#[tokio::test]
async fn numbered_refuses_wrong_winner() {
    assert_numbered_race_refusal(
        Fault::WrongNumberedWinner,
        Fault::WrongNumberedWinner,
        "numbered create read-back differs",
        true,
    )
    .await;
}

#[tokio::test]
async fn numbered_refuses_wrong_revision() {
    assert_numbered_race_refusal(
        Fault::WrongNumberedRevision,
        Fault::WrongNumberedRevision,
        "numbered create read-back differs",
        true,
    )
    .await;
}

#[tokio::test]
async fn numbered_refuses_lost_reply() {
    assert_numbered_race_refusal(
        Fault::LostRaceWinner,
        Fault::LostRaceWinner,
        "create outcome could not be confirmed",
        false,
    )
    .await;
}

#[tokio::test]
async fn numbered_conflict_is_never_replayed() {
    assert_numbered_race_refusal(
        Fault::Healthy,
        Fault::RaceConflict {
            late: false,
            replay_connect: false,
        },
        "create failed",
        false,
    )
    .await;
}

/// An expired request before its send leaves the exact ledger untouched.
#[tokio::test(start_paused = true)]
async fn numbered_deadline_before_send() {
    let stores = ScopedStores::numbered("tests", Fault::Healthy, Fault::Healthy);
    let mut pending = BTreeSet::new();
    let path = stores.prefix.clone().join(NUMBERED_RUN).join(NUMBERED_RACE);
    let result = CHECK_DEADLINE
        .scope(
            now(),
            check_numbered_create(
                stores.numbered_target(),
                &path,
                &format!("{NUMBERED_RUN}/{NUMBERED_RACE}-"),
                ('a', 'b'),
                true,
                NUMBERED_LIMITS.max_read_bytes,
                &mut pending,
            ),
        )
        .await;
    assert!(
        matches!(result, Err(ConditionError::Timeout { .. })),
        "{result:?}"
    );
    stores.assert_numbered_requests(&[]);
    assert!(pending.is_empty());
}

/// Dropping the check preserves each key already exposed to a create.
#[tokio::test]
async fn numbered_cancellation_retains_each_possible_effect() {
    for (first, second, trace) in [
        (Fault::Unresponsive, Fault::Healthy, SEED_CREATE.to_vec()),
        (
            Fault::Healthy,
            Fault::HoldNumberedRead,
            [SEED_REQUESTS, RACE_REQUESTS].concat(),
        ),
        (
            Fault::Healthy,
            Fault::HoldNumbered,
            [SEED_REQUESTS, RACE_CREATES].concat(),
        ),
    ] {
        let stores = ScopedStores::numbered("tests", first, second);
        let mut pending = BTreeSet::new();
        {
            let mut check = pin!(stores.check_numbered(&mut pending));
            poll_fn(|cx| {
                assert!(check.as_mut().poll(cx).is_pending());
                // The racing puts can yield before the read-back starts.
                if stores.first.requests.lock().unwrap().len() >= trace.len() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        }
        stores.assert_numbered_requests(&trace);
        let prefix = stores.prefix.clone().join(NUMBERED_RUN);
        let mut expected = BTreeSet::from([prefix.clone().join(NUMBERED_SEED)]);
        if matches!(second, Fault::HoldNumbered | Fault::HoldNumberedRead) {
            expected.insert(prefix.join(NUMBERED_RACE));
        }
        assert_eq!(pending, expected, "{first:?}, {second:?}");
    }
}

/// A replacement installed after the read stays in the store and in the ledger.
#[tokio::test]
async fn numbered_foreign_replacement_is_retained() {
    let stores = ScopedStores::numbered("tests", Fault::Healthy, Fault::ReplaceNumberedAfterRead);
    let mut pending = BTreeSet::new();
    let report = stores.check_numbered(&mut pending).await.unwrap();
    stores.assert_numbered_requests(&[SEED_REQUESTS, RACE_REQUESTS].concat());
    let prefix = stores.prefix.clone().join(NUMBERED_RUN);
    let path = prefix.clone().join(NUMBERED_RACE);
    assert_eq!(
        pending,
        BTreeSet::from([prefix.join(NUMBERED_SEED), path.clone()])
    );
    assert_eq!(report.retained(), &pending);
    assert_eq!(
        stores
            .first
            .inner
            .get(&path)
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
        &b"foreign"[..]
    );
}

/// An unsettled delivery stays named across the caller's isolated cleanup.
#[tokio::test]
async fn numbered_held_delivery_after_cleanup_stays_pending() {
    Box::pin(tokio::task::LocalSet::new().run_until(async {
        let stores =
            ScopedStores::numbered("tests", Fault::CommitAfterDelete, Fault::NeitherCreate);
        let mut pending = BTreeSet::new();
        let error = stores.check_numbered(&mut pending).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("create outcome could not be confirmed"),
            "{error}"
        );
        stores.assert_numbered_requests(&[SEED_REQUESTS, RACE_CREATES].concat());
        let prefix = stores.prefix.clone().join(NUMBERED_RUN);
        let seed = prefix.clone().join(NUMBERED_SEED);
        let path = prefix.join(NUMBERED_RACE);
        assert!(matches!(
            stores.first.inner.head(&path).await,
            Err(StoreError::NotFound { .. })
        ));
        stores.cleanup.delete(&seed).await.unwrap();
        stores.first.late_commit.notify_one();
        stores.first.committed.notified().await;
        assert!(stores.first.inner.head(&path).await.is_ok());
        assert_eq!(pending, BTreeSet::from([seed, path]));
        stores.assert_numbered_requests(
            &[SEED_REQUESTS, RACE_CREATES, &[(NUMBERED_SEED, "delete")]].concat(),
        );
    }))
    .await;
}

/// A refused first destination leaves the second destination untouched.
#[tokio::test]
async fn numbered_stops_before_the_second_destination_after_a_refusal() {
    let first = ScopedStores::numbered("tests/data", Fault::NeitherCreate, Fault::NeitherCreate);
    let second = ScopedStores::numbered("tests/control", Fault::Healthy, Fault::Healthy);
    let mut pending = BTreeSet::new();
    let result = check_numbered_targets(
        first.numbered_target(),
        Some(second.numbered_target()),
        NUMBERED_LIMITS,
        &mut pending,
        NUMBERED_RUN,
    )
    .await;
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("both creates reported occupancy")
    );
    let prefix = first.prefix.clone().join(NUMBERED_RUN);
    assert_eq!(
        pending,
        BTreeSet::from([
            prefix.clone().join(NUMBERED_SEED),
            prefix.join(NUMBERED_RACE)
        ])
    );
    second.assert_numbered_requests(&[]);
    first.assert_numbered_requests(&[SEED_REQUESTS, RACE_CREATES].concat());
}

/// The controlled adapter sends each failed create once, keeping its exact key.
#[tokio::test(start_paused = true)]
async fn numbered_public_entry_uses_the_controlled_client() {
    for status in [
        reqwest::StatusCode::CONFLICT,
        reqwest::StatusCode::FORBIDDEN,
        reqwest::StatusCode::REQUEST_TIMEOUT,
        reqwest::StatusCode::TOO_MANY_REQUESTS,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
    ] {
        let fixture = ConflictResponse::status(status);
        let client = build_create_client(fixture.builder(), fixture.clone()).unwrap();
        let prefix = Path::from("tests");
        let mut pending = BTreeSet::new();
        let error = check_numbered_storage(
            NumberedProbeTarget {
                first: &client,
                second: &client,
                prefix: &prefix,
            },
            None,
            NUMBERED_LIMITS,
            &mut pending,
        )
        .await
        .unwrap_err();
        let ConditionError::Store {
            operation,
            path,
            source,
        } = error
        else {
            panic!("{status}: {error:?}");
        };
        match status {
            reqwest::StatusCode::FORBIDDEN | reqwest::StatusCode::CONFLICT => {
                assert_eq!(operation, "create");
            }
            _ => assert_eq!(operation, CONFIRM_CREATE),
        }
        if status == reqwest::StatusCode::FORBIDDEN {
            assert!(matches!(source, StoreError::PermissionDenied { .. }));
        }
        if status == reqwest::StatusCode::CONFLICT {
            assert!(is_s3_conflict(&source));
        }
        assert!(path.prefix_matches(&prefix) && path.filename() == Some(NUMBERED_SEED));
        assert_eq!(fixture.calls.load(Ordering::Relaxed), 1, "{status}");
        assert_eq!(pending, BTreeSet::from([path]), "{status}");
    }
}

/// The public entry observes a seed and a race through the controlled S3 clients.
#[tokio::test(start_paused = true)]
async fn numbered_public_entry_reports_success() {
    let service = NumberedHttpService {
        store: Arc::new(FaultStore::new(Fault::Healthy)),
        list_prefix: None,
        requests: Arc::default(),
    };
    let builder = ConflictResponse::status(reqwest::StatusCode::OK).builder();
    let first = build_create_client(builder.clone(), service.clone()).unwrap();
    let second = build_create_client(builder, service.clone()).unwrap();
    let prefix = Path::from("tests");
    let mut pending = BTreeSet::new();
    let report = check_numbered_storage(
        NumberedProbeTarget {
            first: &first,
            second: &second,
            prefix: &prefix,
        },
        None,
        NUMBERED_LIMITS,
        &mut pending,
    )
    .await
    .unwrap();
    let [scratch] = report.scratch_prefixes() else {
        panic!(
            "expected one scratch prefix, got {:?}",
            report.scratch_prefixes()
        );
    };
    assert_eq!(scratch.parent().as_ref(), Some(&prefix));
    assert_eq!(report.limits(), &NUMBERED_LIMITS);
    assert_eq!(
        pending,
        BTreeSet::from([
            scratch.clone().join(NUMBERED_SEED),
            scratch.clone().join(NUMBERED_RACE)
        ])
    );
    assert_eq!(report.retained(), &pending);
    assert_eq!(report.listed_keys(), None);
    assert_eq!(service.store.put_count.load(Ordering::Relaxed), 3);
    assert_eq!(service.store.read_count.load(Ordering::Relaxed), 4);
}

const NUMBERED_LAST: &str = "fffffffffffffffc";

/// Each destination's second handle supplies both newest lookups, exact reads and its scan.
#[tokio::test(start_paused = true)]
async fn numbered_listing_public_entry_checks_both_destinations() {
    let prefixes = [Path::from("tests/data"), Path::from("tests/control")];
    let builder = ConflictResponse::status(reqwest::StatusCode::OK).builder();
    let destinations = prefixes.each_ref().map(|prefix| {
        let store = Arc::new(FaultStore::new(Fault::Healthy));
        [None, Some(prefix.clone())].map(|list_prefix| {
            let service = NumberedHttpService {
                store: store.clone(),
                list_prefix,
                requests: Arc::default(),
            };
            let client = build_create_client(builder.clone(), service.clone()).unwrap();
            (client, service.requests)
        })
    });
    let mut targets = destinations
        .iter()
        .zip(&prefixes)
        .map(|([first, second], prefix)| NumberedProbeTarget {
            first: &first.0,
            second: &second.0,
            prefix,
        });
    let limits = ProbeLimits {
        rounds: 2,
        page_size: 3,
        max_pages: 1,
        ..NUMBERED_LIMITS
    };
    let mut pending = BTreeSet::new();
    let report = check_numbered_listing(
        targets.next().unwrap(),
        targets.next(),
        limits,
        &mut pending,
    )
    .await
    .unwrap();
    let [data, control] = report.scratch_prefixes() else {
        panic!(
            "expected two scratch prefixes, got {:?}",
            report.scratch_prefixes()
        );
    };
    let mut retained = BTreeSet::new();
    for ((scratch, parent), [(_, first), (_, second)]) in
        [data, control].into_iter().zip(prefixes).zip(destinations)
    {
        assert_eq!(scratch.parent().as_ref(), Some(&parent));
        let [seed, race, last] =
            [NUMBERED_SEED, NUMBERED_RACE, NUMBERED_LAST].map(|name| scratch.clone().join(name));
        assert_eq!(
            *first.lock().unwrap(),
            [
                (seed.clone(), "create"),
                (seed.clone(), "read"),
                (race.clone(), "create"),
                (race.clone(), "read"),
                (last.clone(), "create"),
                (last.clone(), "read"),
            ]
        );
        assert_eq!(
            *second.lock().unwrap(),
            [
                (seed.clone(), "read"),
                (race.clone(), "create"),
                (race.clone(), "read"),
                (last.clone(), "create"),
                (last.clone(), "read"),
                (scratch.clone(), "list"),
                (scratch.clone(), "list"),
                (last.clone(), "read"),
                (race.clone(), "read"),
                (scratch.clone(), "list"),
            ]
        );
        retained.extend([seed, race, last]);
    }
    assert_eq!(report.limits(), &limits);
    assert_eq!(report.retained(), &retained);
    assert_eq!(report.listed_keys(), Some(&retained));
    assert_eq!(pending, retained);
}

/// A seed collision stays named and the existing bytes survive.
#[tokio::test]
async fn numbered_retains_seed_collision() {
    let stores = ScopedStores::numbered(
        "tests",
        Fault::ForeignCreate { over_cap: false },
        Fault::Healthy,
    );
    let mut pending = BTreeSet::new();
    let result = stores.check_numbered(&mut pending).await;
    stores.assert_numbered_requests(SEED_CREATE);
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("numbered seed create was refused")
    );
    let path = stores.prefix.clone().join(NUMBERED_RUN).join(NUMBERED_SEED);
    assert_eq!(pending, BTreeSet::from([path.clone()]));
    assert_eq!(
        stores
            .first
            .inner
            .get(&path)
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
        &b"foreign"[..]
    );
}

/// Keep committed keys even when the store answers with a refusal.
#[tokio::test]
async fn numbered_retains_commits_answered_with_403() {
    for (first, second, name, trace) in [
        (
            Fault::CommitAndDeny,
            Fault::Healthy,
            NUMBERED_SEED,
            SEED_CREATE.to_vec(),
        ),
        (
            Fault::ConnectRaceAlways,
            Fault::CommitAndDeny,
            NUMBERED_RACE,
            [SEED_REQUESTS, RACE_CREATES].concat(),
        ),
    ] {
        let stores = ScopedStores::numbered("tests", first, second);
        let mut pending = BTreeSet::new();
        assert!(stores.check_numbered(&mut pending).await.is_err());
        let prefix = stores.prefix.clone().join(NUMBERED_RUN);
        let path = prefix.clone().join(name);
        assert!(stores.first.inner.head(&path).await.is_ok(), "{name}");
        let mut expected = BTreeSet::from([path]);
        if name == NUMBERED_RACE {
            expected.insert(prefix.join(NUMBERED_SEED));
        }
        assert_eq!(pending, expected, "{name}");
        stores.assert_numbered_requests(&trace);
    }
}

/// Remove only a newly recorded key whose two contenders could not open a connection.
#[tokio::test]
async fn numbered_unopened_creates() {
    for (second, preexisting) in [
        (Fault::Healthy, false),
        (Fault::ConnectRaceAlways, false),
        (Fault::ConnectRaceAlways, true),
    ] {
        let stores = ScopedStores::numbered("tests", Fault::ConnectRaceAlways, second);
        let prefix = stores.prefix.clone().join(NUMBERED_RUN);
        let race = prefix.clone().join(NUMBERED_RACE);
        let mut pending: BTreeSet<_> = preexisting.then(|| race.clone()).into_iter().collect();
        let error = stores.check_numbered(&mut pending).await.unwrap_err();
        assert!(matches!(
            error,
            ConditionError::Connect {
                attempt_count: 1,
                ..
            }
        ));
        let mut expected = BTreeSet::from([prefix.join(NUMBERED_SEED)]);
        if second == Fault::Healthy || preexisting {
            expected.insert(race.clone());
        }
        assert_eq!(
            stores.first.inner.head(&race).await.is_ok(),
            second == Fault::Healthy
        );
        assert_eq!(pending, expected);
        stores.assert_numbered_requests(&[SEED_REQUESTS, RACE_CREATES].concat());
    }
}

/// Both reads must return the same object, with bytes consistent with their metadata.
#[tokio::test]
async fn numbered_refuses_missing_or_inconsistent_reads() {
    for (first, second, diagnostic) in [
        (
            Fault::Healthy,
            Fault::NumberedRead(ReplaceSetup::ChangedBody),
            "numbered create read-back differs",
        ),
        (
            Fault::Healthy,
            Fault::WrongNumberedRevision,
            "numbered create read-back differs",
        ),
        (
            Fault::Healthy,
            Fault::NumberedRead(ReplaceSetup::Missing),
            "numbered create read-back differs",
        ),
        (
            Fault::NumberedRead(ReplaceSetup::Missing),
            Fault::NumberedRead(ReplaceSetup::Missing),
            "numbered create read-back differs",
        ),
        (
            Fault::Healthy,
            Fault::OversizeNumberedRead,
            "reading the probe body failed",
        ),
        (
            Fault::Healthy,
            Fault::WrongNumberedSize,
            "numbered read size differs",
        ),
        (
            Fault::Healthy,
            Fault::ShortNumberedSize,
            "numbered read size differs",
        ),
    ] {
        assert_numbered_race_refusal(first, second, diagnostic, true).await;
    }
}

/// A hanging create consumes its request budget, and a ready but late read still times out.
#[tokio::test(start_paused = true)]
async fn numbered_refuses_hanging_and_late_requests() {
    for (first, second, operation, trace) in [
        (Fault::Unresponsive, Fault::Healthy, "create", SEED_CREATE),
        (
            Fault::Healthy,
            Fault::LateNumberedRead,
            "read",
            SEED_REQUESTS,
        ),
    ] {
        let stores = ScopedStores::numbered("tests", first, second);
        let mut pending = BTreeSet::new();
        let start = now();
        let result = if second == Fault::LateNumberedRead {
            let (result, (), _) = poll_pair(
                stores.check_numbered(&mut pending),
                tokio::time::advance(NUMBERED_LIMITS.request_timeout),
            )
            .await;
            result
        } else {
            stores.check_numbered(&mut pending).await
        };
        assert!(
            matches!(result, Err(ConditionError::Timeout { operation: timed, .. }) if timed == operation),
            "{result:?}"
        );
        assert_eq!(start.elapsed(), NUMBERED_LIMITS.request_timeout);
        assert_eq!(
            pending,
            BTreeSet::from([stores.prefix.clone().join(NUMBERED_RUN).join(NUMBERED_SEED)])
        );
        stores.assert_numbered_requests(trace);
    }
}

/// The next destination starts with only the remainder of the shared deadline.
#[tokio::test(start_paused = true)]
async fn numbered_destinations_share_the_deadline() {
    let slow = Fault::SlowRequests(Duration::from_millis(200));
    let first = ScopedStores::numbered("tests/data", slow, slow);
    let second = ScopedStores::numbered("tests/control", Fault::Unresponsive, Fault::Healthy);
    let limits = ProbeLimits {
        check_timeout: Duration::from_millis(1100),
        ..NUMBERED_LIMITS
    };
    let start = now();
    let mut pending = BTreeSet::new();
    let result = check_numbered_targets(
        first.numbered_target(),
        Some(second.numbered_target()),
        limits,
        &mut pending,
        NUMBERED_RUN,
    )
    .await;
    let prefix = first.prefix.clone().join(NUMBERED_RUN);
    let second_seed = second.prefix.clone().join(NUMBERED_RUN).join(NUMBERED_SEED);
    assert!(
        matches!(result, Err(ConditionError::Timeout { operation: "create", ref path }) if path == &second_seed),
        "{result:?}"
    );
    assert_eq!(start.elapsed(), limits.check_timeout);
    assert_eq!(
        pending,
        BTreeSet::from([
            prefix.clone().join(NUMBERED_SEED),
            prefix.join(NUMBERED_RACE),
            second_seed
        ])
    );
    first.assert_numbered_requests(&[SEED_REQUESTS, RACE_REQUESTS].concat());
    second.assert_numbered_requests(SEED_CREATE);
}

/// A shared deadline exhausted at the destination boundary leaves the second store untouched.
#[tokio::test(start_paused = true)]
async fn numbered_deadline_expires_between_destinations() {
    let first =
        ScopedStores::numbered("tests/data", Fault::Healthy, Fault::ExhaustNumberedDeadline);
    let second = ScopedStores::numbered("tests/control", Fault::Healthy, Fault::Healthy);
    let mut pending = BTreeSet::new();
    let result = EXPIRE_AFTER_CONFLICT
        .scope(
            Cell::new(None),
            check_numbered_targets(
                first.numbered_target(),
                Some(second.numbered_target()),
                NUMBERED_LIMITS,
                &mut pending,
                NUMBERED_RUN,
            ),
        )
        .await;
    let prefix = first.prefix.clone().join(NUMBERED_RUN);
    let blocked = second.prefix.clone().join(NUMBERED_RUN).join(NUMBERED_SEED);
    assert!(
        matches!(result, Err(ConditionError::Timeout { operation: "create", ref path }) if path == &blocked),
        "{result:?}"
    );
    assert_eq!(
        pending,
        BTreeSet::from([
            prefix.clone().join(NUMBERED_SEED),
            prefix.join(NUMBERED_RACE)
        ])
    );
    first.assert_numbered_requests(&[SEED_REQUESTS, RACE_REQUESTS].concat());
    second.assert_numbered_requests(&[]);
}

/// A final read can complete just before expiry while the report would be too late.
#[tokio::test(start_paused = true)]
async fn numbered_deadline_expires_before_report() {
    let stores = ScopedStores::numbered("tests", Fault::Healthy, Fault::ExhaustNumberedDeadline);
    let mut pending = BTreeSet::new();
    let result = EXPIRE_AFTER_CONFLICT
        .scope(Cell::new(None), stores.check_numbered(&mut pending))
        .await;
    assert!(
        matches!(result, Err(ConditionError::Timeout { ref path, .. }) if path == &stores.prefix),
        "{result:?}"
    );
    stores.assert_numbered_requests(&[SEED_REQUESTS, RACE_REQUESTS].concat());
    let prefix = stores.prefix.clone().join(NUMBERED_RUN);
    assert_eq!(
        pending,
        BTreeSet::from([
            prefix.clone().join(NUMBERED_SEED),
            prefix.join(NUMBERED_RACE)
        ])
    );
}

const LIST_SCRATCH: &str = "tests/conditions-0123456789abcdef";
const LIST_NEWEST: &str = "tests/conditions-0123456789abcdef/fffffffffffffffd";
const LIST_PREDECESSOR: &str = "tests/conditions-0123456789abcdef/fffffffffffffffe";
const LIST_NESTED: &str = "tests/conditions-0123456789abcdef/nested/fffffffffffffffd";
const LIST_SEED_BODY: &str = "conditions-0123456789abcdef/00000000/00000000a";
const LIST_NEWEST_BODY: &str = "conditions-0123456789abcdef/00000001/00000000a";

/// Adds LIST calls to the same trace as exact GETs and creates.
#[derive(Debug)]
struct TracedList {
    script: ScriptedListStore,
    trace: RecordedRequests,
    timing: ListTiming,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListTiming {
    Ready,
    Pending,
    Yield,
}

impl PaginatedListStore for TracedList {
    /// Records the LIST in the shared trace before dispatching its scripted reply.
    fn list_paginated<'a, 'b, 'f>(
        &'a self,
        prefix: Option<&'b str>,
        opts: object_store::list::PaginatedListOptions,
    ) -> BoxFut<'f, object_store::list::PaginatedListResult>
    where
        'a: 'f,
        'b: 'f,
        Self: 'f,
    {
        self.trace
            .lock()
            .unwrap()
            .push((Path::parse(prefix.unwrap()).unwrap(), "list"));
        Box::pin(async move {
            match self.timing {
                ListTiming::Ready => {}
                ListTiming::Pending => return std::future::pending().await,
                ListTiming::Yield => tokio::task::yield_now().await,
            }
            self.script.list_paginated(prefix, opts).await
        })
    }
}

const TIP_REQUESTS: &[(&str, &str)] = &[
    ("", "list"),
    ("", "list"),
    (NUMBERED_RACE, "read"),
    (NUMBERED_SEED, "read"),
];

impl ScopedStores {
    /// Runs the full check with two correct newest replies followed by the given scan pages.
    async fn check_numbered_listing(
        &self,
        scan: impl IntoIterator<Item = object_store::list::PaginatedListResult>,
        pending: &mut BTreeSet<Path>,
    ) -> (
        Result<NumberedProbeReport, ConditionError>,
        ScriptedListStore,
    ) {
        let listing = TracedList {
            script: ScriptedListStore::new(
                [
                    Ok(page(&[LIST_NEWEST], &[], Some("newest-1"))),
                    Ok(page(&[LIST_NEWEST], &[], Some("newest-2"))),
                ]
                .into_iter()
                .chain(scan.into_iter().map(Ok))
                .collect(),
            ),
            trace: self.first.requests.clone(),
            timing: ListTiming::Ready,
        };
        let result = check_numbered_targets_with_listing(
            self.numbered_target(),
            None,
            NUMBERED_LIMITS,
            pending,
            NUMBERED_RUN,
            [Some(&listing), None],
        )
        .await;
        (result, listing.script)
    }
}

/// The known newest is listed twice before exact reads, then both keys are paged.
#[tokio::test]
async fn numbered_listing_observes_both_keys_in_request_order() {
    let stores = ScopedStores::numbered("tests", Fault::Healthy, Fault::Healthy);
    let mut pending = BTreeSet::new();
    let (result, script) = stores
        .check_numbered_listing(
            [
                page(&[LIST_NEWEST], &[], Some("scan")),
                page(&[LIST_PREDECESSOR], &[], None),
            ],
            &mut pending,
        )
        .await;
    let report = result.unwrap();
    assert_eq!(report.retained(), &pending);
    assert_eq!(report.listed_keys(), Some(&pending));
    assert_eq!(
        pending,
        [Path::from(LIST_NEWEST), Path::from(LIST_PREDECESSOR)].into()
    );
    stores.assert_numbered_requests(
        &[
            SEED_REQUESTS,
            RACE_REQUESTS,
            TIP_REQUESTS,
            &[("", "list"), ("", "list")],
        ]
        .concat(),
    );
    let calls = script.calls.lock().unwrap();
    assert_eq!(calls.len(), 4);
    for ((prefix, options), token) in calls.iter().zip([None, None, None, Some("scan")]) {
        assert_eq!(
            prefix.as_deref(),
            Some("tests/conditions-0123456789abcdef/")
        );
        assert_eq!(options.max_keys, Some(1));
        assert_eq!(options.delimiter, None);
        assert_eq!(options.page_token.as_deref(), token);
    }
}

/// A correct newest lookup cannot establish that the earlier keys were listed.
#[tokio::test]
async fn numbered_listing_retains_keys_when_an_older_key_is_hidden() {
    let stores = ScopedStores::numbered("tests", Fault::Healthy, Fault::Healthy);
    let mut pending = BTreeSet::new();
    let (result, _) = stores
        .check_numbered_listing([page(&[LIST_NEWEST], &[], None)], &mut pending)
        .await;
    let error = result.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("numbered listing stopped before all retained keys"),
        "{error}"
    );
    assert_eq!(
        pending,
        [Path::from(LIST_NEWEST), Path::from(LIST_PREDECESSOR)].into()
    );
    stores.assert_numbered_requests(
        &[SEED_REQUESTS, RACE_REQUESTS, TIP_REQUESTS, &[("", "list")]].concat(),
    );
}

/// LIST uses both deadlines, and dropping a stalled LIST preserves the caller's ledger.
#[tokio::test(start_paused = true)]
async fn numbered_listing_deadlines_and_cancellation() {
    let shared = Duration::from_millis(1100);
    let request = NUMBERED_LIMITS.request_timeout;
    let caller_key = Path::from("previous/run/key");
    let retained = BTreeSet::from([
        caller_key.clone(),
        Path::from(LIST_NEWEST),
        Path::from(LIST_PREDECESSOR),
    ]);
    for (timing, fault, check_timeout, expires_at) in [
        (
            ListTiming::Pending,
            Fault::Healthy,
            NUMBERED_LIMITS.check_timeout,
            None,
        ),
        (
            ListTiming::Pending,
            Fault::Healthy,
            NUMBERED_LIMITS.check_timeout,
            Some(request),
        ),
        (
            ListTiming::Pending,
            Fault::SlowRequests(Duration::from_millis(200)),
            shared,
            Some(shared),
        ),
        (
            ListTiming::Yield,
            Fault::Healthy,
            NUMBERED_LIMITS.check_timeout,
            Some(request),
        ),
    ] {
        let stores = ScopedStores::numbered("tests", fault, fault);
        let listing = TracedList {
            script: ScriptedListStore::new(vec![
                Ok(page(&[LIST_NEWEST], &[], Some("newest"))),
                Ok(page(&[LIST_NEWEST], &[], Some("newest"))),
                Ok(page(&[LIST_NEWEST], &[], Some("scan"))),
                Ok(page(&[LIST_PREDECESSOR], &[], None)),
            ]),
            trace: stores.first.requests.clone(),
            timing,
        };
        let start = now();
        let mut pending = BTreeSet::from([caller_key.clone()]);
        {
            let mut check = pin!(check_numbered_targets_with_listing(
                stores.numbered_target(),
                None,
                ProbeLimits {
                    check_timeout,
                    ..NUMBERED_LIMITS
                },
                &mut pending,
                NUMBERED_RUN,
                [Some(&listing), None],
            ));
            if timing == ListTiming::Yield || expires_at.is_none() {
                poll_fn(|cx| {
                    assert!(check.as_mut().poll(cx).is_pending());
                    let trace = listing.trace.lock().unwrap();
                    if matches!(trace.last(), Some((_, "list"))) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
            if timing == ListTiming::Yield {
                assert_eq!(start.elapsed(), Duration::ZERO);
                tokio::time::advance(request).await;
            }
            if let Some(expires_at) = expires_at {
                let result = timeout(Duration::from_secs(2), check)
                    .await
                    .expect("the probe must enforce its own listing deadline");
                assert!(
                    matches!(result, Err(ConditionError::Timeout { operation: "list", ref path }) if path.as_ref() == LIST_SCRATCH),
                    "{timing:?}, {fault:?}: {result:?}"
                );
                assert_eq!(start.elapsed(), expires_at, "{timing:?}, {fault:?}");
            }
        }
        assert_eq!(
            listing.script.call_count(),
            usize::from(timing == ListTiming::Yield)
        );
        stores.assert_numbered_requests(&[SEED_REQUESTS, RACE_REQUESTS, &[("", "list")]].concat());
        assert_eq!(
            pending, retained,
            "{timing:?}, {fault:?}, deadline {expires_at:?}"
        );
    }
}

/// A listing store error keeps the operation, prefix and original source.
#[tokio::test]
async fn numbered_listing_preserves_store_error() {
    let script = ScriptedListStore::new(vec![Err(StoreError::Generic {
        store: "fixture",
        source: "listing failed in fixture".into(),
    })]);
    let prefix = Path::from(LIST_SCRATCH);
    let error = list_numbered_page(&script, &prefix, 1, None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ConditionError::Store { operation: "list", path, source: StoreError::Generic { store: "fixture", source } }
            if path == prefix && source.to_string() == "listing failed in fixture"
    ));
    assert_eq!(script.call_count(), 1);
}

/// A bad observation cannot be replaced by a later correct one.
#[tokio::test]
async fn numbered_listing_refuses_either_incorrect_newest_answer() {
    for (keys, tokens, diagnostic, call_count) in [
        (
            [Some(LIST_NESTED), Some(LIST_NEWEST)],
            [Some("more"); 2],
            "nested key below prefix",
            1,
        ),
        (
            [Some(LIST_NEWEST), Some(LIST_PREDECESSOR)],
            [Some("more"); 2],
            "numbered newest listing differs",
            2,
        ),
        (
            [
                Some("tests/conditions-0123456789abcdef/wrong-fffffffffffffffd"),
                Some(LIST_NEWEST),
            ],
            [Some("more"); 2],
            "numbered newest listing differs",
            1,
        ),
        (
            [None, None],
            [None; 2],
            "numbered newest listing differs",
            1,
        ),
        (
            [Some(LIST_NEWEST); 2],
            [None, Some("more")],
            "numbered newest listing has no continuation",
            1,
        ),
        (
            [Some(LIST_NEWEST); 2],
            [Some("more"), None],
            "numbered newest listing has no continuation",
            2,
        ),
    ] {
        let store = FaultStore::new(Fault::Healthy);
        let script = ScriptedListStore::new(
            keys.into_iter()
                .zip(tokens)
                .map(|(key, token)| Ok(page(key.as_slice(), &[], token)))
                .collect(),
        );
        let scratch = Path::from(LIST_SCRATCH);
        let tip = Path::from(LIST_NEWEST);
        let predecessor = Path::from(LIST_PREDECESSOR);
        let error = verify_numbered_tip(
            &script,
            &store,
            &scratch,
            [(&tip, LIST_NEWEST_BODY), (&predecessor, LIST_SEED_BODY)],
            NUMBERED_LIMITS.max_read_bytes,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains(diagnostic), "{error}");
        assert_eq!(script.call_count(), call_count);
        assert!(store.requests.lock().unwrap().is_empty());
    }
}

/// A wrong link cannot pass even if the whole returned bodies match the submitted fixture.
#[tokio::test]
async fn numbered_listing_checks_the_edge_independently_of_expected_bytes() {
    let store = FaultStore::new(Fault::Healthy);
    let tip = Path::from(LIST_NEWEST);
    let predecessor = Path::from(LIST_PREDECESSOR);
    let wrong_edge = "conditions-0123456789abcdef/00000001/00000002a";
    store.inner.put(&tip, wrong_edge.into()).await.unwrap();
    store
        .inner
        .put(&predecessor, LIST_SEED_BODY.into())
        .await
        .unwrap();
    let script = ScriptedListStore::new(vec![
        Ok(page(&[LIST_NEWEST], &[], Some("first"))),
        Ok(page(&[LIST_NEWEST], &[], Some("second"))),
    ]);
    let error = verify_numbered_tip(
        &script,
        &store,
        &Path::from(LIST_SCRATCH),
        [(&tip, wrong_edge), (&predecessor, LIST_SEED_BODY)],
        NUMBERED_LIMITS.max_read_bytes,
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("numbered predecessor link differs"),
        "{error}"
    );
    assert_eq!(
        *store.requests.lock().unwrap(),
        [(tip, "read"), (predecessor, "read")]
    );
}

/// Exact reads require the entire predecessor and stop at the request deadline.
#[tokio::test(start_paused = true)]
async fn numbered_listing_refuses_missing_cut_or_stalled_records() {
    for (fault, tip_body, previous, diagnostic, expected_reads) in [
        (
            Fault::Healthy,
            None,
            Some(LIST_SEED_BODY),
            "numbered newest record is missing",
            1,
        ),
        (
            Fault::Healthy,
            Some(LIST_NEWEST_BODY),
            None,
            "numbered predecessor is missing",
            2,
        ),
        (
            Fault::Healthy,
            Some(LIST_NEWEST_BODY),
            Some("conditions-0123456789abcdef/00000000/00000000b"),
            "numbered predecessor bytes differ",
            2,
        ),
        (
            Fault::Healthy,
            Some(LIST_NEWEST_BODY),
            Some("conditions-0123456789abcdef/00000000"),
            "numbered predecessor bytes differ",
            2,
        ),
        (
            Fault::HoldNumberedRead,
            Some(LIST_NEWEST_BODY),
            Some(LIST_SEED_BODY),
            "read timed out",
            1,
        ),
        (
            Fault::Healthy,
            Some("different run              /00000001/00000000a"),
            Some(LIST_SEED_BODY),
            "numbered newest bytes differ",
            2,
        ),
    ] {
        let store = FaultStore::new(fault);
        let tip = Path::from(LIST_NEWEST);
        let predecessor = Path::from(LIST_PREDECESSOR);
        if let Some(tip_body) = tip_body {
            store.inner.put(&tip, tip_body.into()).await.unwrap();
        }
        if let Some(previous) = previous {
            store
                .inner
                .put(&predecessor, previous.into())
                .await
                .unwrap();
        }
        let listing = TracedList {
            script: ScriptedListStore::new(vec![
                Ok(page(&[LIST_NEWEST], &[], Some("first"))),
                Ok(page(&[LIST_NEWEST], &[], Some("second"))),
            ]),
            trace: store.requests.clone(),
            timing: ListTiming::Ready,
        };
        let scratch = Path::from(LIST_SCRATCH);
        let error = timeout(
            Duration::from_secs(2),
            NUMBERED_REQUEST_TIMEOUT.scope(
                NUMBERED_LIMITS.request_timeout,
                verify_numbered_tip(
                    &listing,
                    &store,
                    &scratch,
                    [(&tip, LIST_NEWEST_BODY), (&predecessor, LIST_SEED_BODY)],
                    NUMBERED_LIMITS.max_read_bytes,
                ),
            ),
        )
        .await
        .expect("the probe must enforce its own request deadline")
        .unwrap_err();
        assert!(error.to_string().contains(diagnostic), "{error}");
        let mut expected = vec![(scratch.clone(), "list"), (scratch, "list"), (tip, "read")];
        if expected_reads == 2 {
            expected.push((predecessor, "read"));
        }
        assert_eq!(*store.requests.lock().unwrap(), expected);
    }
}

/// Missing keys, unexpected keys and incomplete scans cannot pass as complete.
#[tokio::test]
async fn numbered_listing_refuses_incomplete_pages() {
    const THIRD: &str = "tests/conditions-0123456789abcdef/fffffffffffffffc";
    const EXTRA: &str = "tests/conditions-0123456789abcdef/ffffffffffffffff";
    for (responses, diagnostic, pages, page_size, max_pages) in [
        (
            vec![page(&[], &[], None)],
            "numbered listing stopped before all retained keys",
            1,
            1,
            3,
        ),
        (
            vec![page(&[THIRD], &[], None)],
            "numbered listing stopped before all retained keys",
            1,
            1,
            3,
        ),
        (
            vec![
                page(&[THIRD], &[], Some("next")),
                page(&[LIST_PREDECESSOR], &[], None),
            ],
            "numbered listing differs from retained keys",
            2,
            1,
            3,
        ),
        (
            vec![page(&[THIRD], &[], Some("next")), page(&[THIRD], &[], None)],
            "keys out of lexical order",
            2,
            1,
            3,
        ),
        (
            vec![
                page(&[THIRD], &[], Some("next")),
                page(&[LIST_NEWEST], &[], Some("last")),
                page(&[LIST_PREDECESSOR], &[], None),
            ],
            "numbered listing exceeded page limit",
            2,
            2,
            2,
        ),
        (
            vec![
                page(&[THIRD, LIST_NEWEST], &[], Some("next")),
                page(&[LIST_PREDECESSOR, EXTRA], &[], None),
            ],
            "numbered listing differs from retained keys",
            2,
            2,
            2,
        ),
        (
            vec![
                page(&[THIRD, LIST_NEWEST], &[], Some("next")),
                page(&[LIST_PREDECESSOR], &[], Some("extra")),
            ],
            "numbered listing continues past retained keys",
            2,
            2,
            2,
        ),
    ] {
        let script = ScriptedListStore::new(responses.into_iter().map(Ok).collect());
        let expected = [THIRD, LIST_NEWEST, LIST_PREDECESSOR]
            .map(Path::from)
            .into();
        let error = check_numbered_pages(
            &script,
            &Path::from(LIST_SCRATCH),
            &expected,
            ProbeLimits {
                page_size,
                max_pages,
                ..NUMBERED_LIMITS
            },
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains(diagnostic), "{error}");
        assert_eq!(script.call_count(), pages);
    }
}
