// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use object_store::aws::{AmazonS3Builder, S3ConditionalPut};
use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpRequest, HttpResponse, HttpService,
};
use object_store::memory::InMemory;
use object_store::{
    ClientOptions, CopyOptions, Extensions, GetOptions, GetResult, ListResult, MultipartUpload,
    ObjectMeta, PutMultipartOptions, PutOptions, PutPayload, PutResult, RetryConfig,
};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    OverwriteTaken,
    AcceptTaken,
    BothCreate,
    NeitherCreate,
    AcceptStale,
    BothReplace,
    ReplaceMissing,
    StaleRead,
    OwnCreateTaken,
    OwnReplaceStale,
    RejectRecreate,
    EqualEtag,
    MissingPutRevision,
    Healthy,
    AliasRounds,
    LostCreate,
    LostEqualReplace,
    RefusedEqualReplace,
    DeleteReportedMissing,
    CreateDeadline,
    LostCreateAndUnreadable,
    NoDelete,
    AcceptPreDeleteRevision,
    SizeRevision,
    InvisibleToFirst,
    RefuseWrites,
    CreateOverlapOnly,
    MissingS3Etag,
    ForeignCreate,
    CommitAfterDelete,
    DeleteError,
    EqualRevision,
    CleanupRefill,
    RaceConflict,
    CommitAndDeny,
    CommitAndConflict,
    EmptyPutEtag,
    CommitBetweenReads,
    CommitThenMissing,
    ForeignRace,
    ForeignRaceThenMissing,
    ForeignConflict,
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
    race_read_count: AtomicUsize,
    conflict_create_count: AtomicUsize,
    conflict_replace_count: AtomicUsize,
    late_commit: std::sync::Arc<tokio::sync::Notify>,
    committed: std::sync::Arc<tokio::sync::Notify>,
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
            race_read_count: AtomicUsize::new(0),
            conflict_create_count: AtomicUsize::new(0),
            conflict_replace_count: AtomicUsize::new(0),
            late_commit: std::sync::Arc::new(tokio::sync::Notify::new()),
            committed: std::sync::Arc::new(tokio::sync::Notify::new()),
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
struct ConflictResponse;

impl ConflictResponse {
    /// Returns the error from an S3 conditional PUT through an in-process HTTP service.
    async fn put(path: &Path, mode: PutMode) -> object_store::Result<PutResult> {
        AmazonS3Builder::new()
            .with_http_connector(Self)
            .with_bucket_name("scratch")
            .with_skip_signature(true)
            .with_conditional_put(S3ConditionalPut::ETagMatch)
            .with_retry(RetryConfig {
                max_retries: 0,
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
        *response.status_mut() = reqwest::StatusCode::CONFLICT;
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
    // Change only the named operation. Delegate other operations to InMemory.
    #[expect(
        clippy::too_many_lines,
        reason = "keeps the independent PUT fault cases together"
    )]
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
            let name = path.filename().unwrap();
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
                && self.fault == Fault::RaceConflict
                && conflict_count.fetch_add(1, Ordering::Relaxed) != 0;
            if race && !repeat {
                self.race.wait().await;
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
                (_, Fault::RaceConflict, _) if race && !repeat => {
                    return ConflictResponse::put(path, opts.mode).await;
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
                (PutMode::Create, Fault::ForeignCreate, "create") if exists.is_none() => {
                    self.inner
                        .put(path, PutPayload::from_static(&[b'x'; 129]))
                        .await?;
                    return Err(taken());
                }
                (PutMode::Create, Fault::ForeignConflict, "create") => {
                    self.inner
                        .put(path, PutPayload::from_static(b"foreign"))
                        .await?;
                    return ConflictResponse::put(path, PutMode::Create).await;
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
                (PutMode::Create, Fault::CreateDeadline, "create") if exists.is_none() => {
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
            let size = payload.content_length();
            let mut result = self.inner.put_opts(path, payload, opts).await?;
            if self.fault == Fault::SizeRevision && name == "create" {
                result.e_tag = Some(size.to_string());
            }
            if self.fault == Fault::EqualEtag && name == "equal" {
                // InMemory changes the validator each write. Expose it as
                // the version ID alongside a stable content ETag.
                result.version = result.e_tag.replace("\"equal\"".to_owned());
            }
            if matches!(self.fault, Fault::MissingPutRevision | Fault::EmptyPutEtag) {
                result.e_tag = (self.fault == Fault::EmptyPutEtag).then(String::new);
                result.version = None;
            }
            Ok(result)
        })
    }

    // Exposes the selected backend's stale body or revision metadata when requested.
    fn get_opts<'a, 'b, 'f>(&'a self, path: &'b Path, opts: GetOptions) -> BoxFut<'f, GetResult>
    where
        'a: 'f,
        'b: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            self.read_count.fetch_add(1, Ordering::Relaxed);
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

    fn delete_stream(&self, paths: BoxStream<Path>) -> BoxStream<Path> {
        if self.fault == Fault::DeleteError {
            return Box::pin(DeleteReportedMissing(paths));
        }
        if self.fault == Fault::NoDelete {
            return paths;
        }
        let deleted = self.inner.delete_stream(paths);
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
    let report = check_conditional_writes(&store, &store, &prefix, NonZeroU32::new(3).unwrap())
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

/// Checks the diagnostic for each independently injected fault.
#[tokio::test]
async fn names_each_broken_condition() {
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
            Fault::RejectRecreate,
            "create after delete was refused",
            "deleted",
        ),
    ] {
        let store = FaultStore::new(fault);
        let result =
            check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN).await;
        match result {
            Err(ConditionError::Failed { condition, path }) => {
                assert_eq!(condition, expected, "{fault:?}");
                assert_eq!(path.filename(), Some(name), "{fault:?}");
            }
            other => panic!("{fault:?}: expected {expected}, got {other:?}"),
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

/// Counts writes where the observed bytes attribute a refused response.
#[tokio::test]
async fn counts_own_write_reported_taken_or_stale() {
    for fault in [Fault::OwnCreateTaken, Fault::OwnReplaceStale] {
        let store = FaultStore::new(fault);
        let report = check_conditional_writes(
            &store,
            &store,
            &Path::from("tests"),
            NonZeroU32::new(2).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(report.own_write_reported_taken_count, 1, "{fault:?}");
    }
}

/// A new version ID can accompany an unchanged `ETag`.
#[tokio::test]
async fn reports_when_equal_bytes_change_the_enforced_version() {
    let store = FaultStore::new(Fault::EqualEtag);
    let report = check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN)
        .await
        .unwrap();
    assert!(!report.equal_bytes_keep_revision);
}

/// A read-back revision cannot stand in for the first PUT's revision.
#[tokio::test]
async fn rejects_revision_supplied_only_by_read_back() {
    let store = FaultStore::new(Fault::MissingPutRevision);
    let error = check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN)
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
    let error = check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN)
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
        &Path::from("tests"),
        NonZeroU32::new(2).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("neither racing create won"));
}

/// An ambiguous response is settled by the current body and revision.
#[tokio::test]
async fn accepts_commits_after_lost_responses() {
    for fault in [Fault::LostCreate, Fault::CreateDeadline] {
        let store = FaultStore::new(fault);
        let report =
            check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN)
                .await
                .unwrap_or_else(|error| panic!("{fault:?}: {error}"));
        assert!(!report.equal_bytes_keep_revision);
        assert_eq!(report.may_appear_later.len(), 1);
        assert_eq!(
            report.may_appear_later.first().unwrap().filename(),
            Some("create")
        );
    }
}

/// Checks ambiguity in the equal-body case separately from a fresh create.
#[tokio::test]
async fn accepts_equal_replace_after_lost_response() {
    let store = FaultStore::new(Fault::LostEqualReplace);
    let report = check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN)
        .await
        .unwrap();
    assert!(!report.equal_bytes_keep_revision);
}

/// Same-size writes expose validators based only on length.
#[tokio::test]
async fn rejects_size_based_revision() {
    let store = FaultStore::new(Fault::SizeRevision);
    let error = check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN)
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
    let error = check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN)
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
    let error = check_conditional_writes(&first, &second, &Path::from("tests"), NonZeroU32::MIN)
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
    let error = check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN)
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
    let error = check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN)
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
    check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN)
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
    let error = check_conditional_writes(&store, &store, &prefix, NonZeroU32::MIN)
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
    let error = check_conditional_writes(&first, &second, &Path::from("tests"), NonZeroU32::MIN)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ConditionError::Observations {
            inconclusive_round_count: 2,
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
        ..FaultStore::new(Fault::RaceConflict)
    };
    let report = check_conditional_writes(&first, &second, &Path::from("tests"), NonZeroU32::MIN)
        .await
        .unwrap();
    assert_eq!(report.overlapped_round_count, 2);
    assert_eq!(report.inconclusive_round_count, 0);
    assert_eq!(second.conflict_create_count.load(Ordering::Relaxed), 2);
    assert_eq!(second.conflict_replace_count.load(Ordering::Relaxed), 2);
}

/// Each race kind must produce an overlapping, decisive round.
#[tokio::test]
async fn create_overlap_cannot_cover_serial_replaces() {
    let store = FaultStore::new(Fault::CreateOverlapOnly);
    let error = check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("no racing replaces overlapped"));
}

/// A request can commit after its key was confirmed absent during cleanup.
#[tokio::test]
async fn reports_late_create_even_when_the_check_passes() {
    Box::pin(tokio::task::LocalSet::new().run_until(async {
        let store = FaultStore::new(Fault::CommitAfterDelete);
        let prefix = Path::from("tests");
        let report = check_conditional_writes(&store, &store, &prefix, NonZeroU32::new(2).unwrap())
            .await
            .unwrap();
        assert_eq!(report.overlapped_round_count, 3);
        store.late_commit.notify_one();
        store.committed.notified().await;
        let mut keys = store.inner.list(Some(&prefix));
        let key = poll_fn(|cx| keys.as_mut().poll_next(cx))
            .await
            .unwrap()
            .unwrap()
            .location;
        assert_eq!(key.filename(), Some("create-race-0"));
        assert_eq!(report.may_appear_later, BTreeSet::from([key]));
        assert_eq!(report.inconclusive_round_count, 1);
    }))
    .await;
}

/// A delayed create can become visible between the race's two reads.
#[tokio::test]
async fn late_create_between_reads_is_inconclusive() {
    Box::pin(tokio::task::LocalSet::new().run_until(async {
        let store = FaultStore::new(Fault::CommitBetweenReads);
        let report = check_conditional_writes(
            &store,
            &store,
            &Path::from("tests"),
            NonZeroU32::new(2).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(report.overlapped_round_count, 3);
        assert_eq!(report.inconclusive_round_count, 1);
        assert_eq!(
            report.may_appear_later,
            BTreeSet::from([report.scratch_prefix.join("create-race-0")])
        );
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
        let result =
            check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN).await;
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
    let error = check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN)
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
    let store = FaultStore::new(Fault::ForeignCreate);
    let prefix = Path::from("tests");
    let result = check_conditional_writes(&store, &store, &prefix, NonZeroU32::MIN).await;
    assert_eq!(only_object(&store, &prefix).await, [b'x'; 129][..]);
    result.unwrap();
}

/// A refused contender does not claim foreign bytes even if its peer is unsettled.
#[tokio::test]
async fn refused_foreign_race_survives_cleanup() {
    let store = FaultStore::new(Fault::ForeignRace);
    let report = check_conditional_writes(
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::new(2).unwrap(),
    )
    .await
    .unwrap();
    let key = report.scratch_prefix.join("create-race-0");
    assert_eq!(report.may_appear_later, BTreeSet::from([key.clone()]));
    assert_eq!(
        store.inner.get(&key).await.unwrap().bytes().await.unwrap(),
        b"foreign"[..]
    );
}

/// A foreign object that only one handle can read is not deleted.
#[tokio::test]
async fn half_visible_foreign_race_survives_cleanup() {
    let store = FaultStore::new(Fault::ForeignRaceThenMissing);
    let prefix = Path::from("tests");
    let error = check_conditional_writes(&store, &store, &prefix, NonZeroU32::MIN)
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
    let store = FaultStore::new(Fault::ForeignConflict);
    let prefix = Path::from("tests");
    check_conditional_writes(&store, &store, &prefix, NonZeroU32::MIN)
        .await
        .unwrap();
    assert_eq!(only_object(&store, &prefix).await, b"foreign"[..]);
}

/// A create that the earlier read shows cannot be missing from the later one.
#[tokio::test]
async fn read_that_goes_back_fails_the_race() {
    let store = FaultStore::new(Fault::CommitThenMissing);
    let error = check_conditional_writes(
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
    delete_objects(&store, &prefix, &mut pending, Some("run-1/")).await;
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
        delete(&store, &store, &key).await.1,
        Err(ConditionError::Store {
            operation: "delete",
            source: StoreError::NotFound { .. },
            ..
        })
    ));
}

/// A store can acknowledge an equal-body replacement and keep its validator.
#[tokio::test]
async fn reports_when_equal_bytes_keep_the_revision() {
    let store = FaultStore::new(Fault::EqualRevision);
    let report = check_conditional_writes(&store, &store, &Path::from("tests"), NonZeroU32::MIN)
        .await
        .unwrap();
    assert!(report.equal_bytes_keep_revision);
}
