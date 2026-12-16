// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use granary_core::hash::GrainId;
use granary_store::backend::GranaryStore;
use granary_store::shield::ShieldedStore;
use http_body_util::Empty;
use hyper::body::{Body, Bytes, Frame};
use hyper::{Request, StatusCode, header};
use object_store::aws::{AmazonS3, AmazonS3Builder};
use object_store::client::{HttpConnector, HttpResponseBody};
use object_store::path::Path;
use object_store::{ClientOptions, ObjectStoreExt as _};

use crate::GrainService;
use crate::adapter::TEST_WORKER_THREADS;

use super::*;

const CHUNK: &[u8] = &[b'a'; 4096];

#[derive(Debug)]
struct Origin {
    status: StatusCode,
    chunks: usize,
    polls: Arc<AtomicUsize>,
}

struct ResponseChunks {
    remaining: usize,
    polls: Arc<AtomicUsize>,
}

impl Body for ResponseChunks {
    type Data = Bytes;
    type Error = HttpError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, HttpError>>> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        self.remaining -= 1;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(CHUNK)))))
    }
}

impl HttpService for Origin {
    fn call<'a, 'future>(
        &'a self,
        _: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send + 'future>>
    where
        'a: 'future,
        Self: 'future,
    {
        Box::pin(async move {
            let mut response = hyper::Response::builder().status(self.status);
            if self.status.is_success() {
                response = response
                    .header("content-length", self.chunks * CHUNK.len())
                    .header("last-modified", "Thu, 01 Jan 1970 00:00:00 GMT")
                    .header("etag", "\"fixture\"");
            }
            Ok(response
                .body(HttpResponseBody::new(ResponseChunks {
                    remaining: self.chunks,
                    polls: self.polls.clone(),
                }))
                .unwrap())
        })
    }
}

#[derive(Debug)]
struct Connector(HttpClient);

impl HttpConnector for Connector {
    fn connect(&self, _: &ClientOptions) -> object_store::Result<HttpClient> {
        Ok(HttpClient::new(BoundedErrorBody(self.0.clone())))
    }
}

fn store(status: StatusCode, chunks: usize) -> (AmazonS3, Arc<AtomicUsize>) {
    let polls = Arc::new(AtomicUsize::new(0));
    let origin = HttpClient::new(Origin {
        status,
        chunks,
        polls: polls.clone(),
    });
    let store = AmazonS3Builder::new()
        .with_bucket_name("fixture")
        .with_region("us-east-1")
        .with_access_key_id("fixture")
        .with_secret_access_key("fixture")
        .with_http_connector(Connector(origin))
        .build()
        .unwrap();
    (store, polls)
}

async fn get(status: StatusCode, chunks: usize) -> (Result<Bytes, object_store::Error>, usize) {
    let (store, polls) = store(status, chunks);
    let result = match store.get(&Path::from("release")).await {
        Ok(result) => result.bytes().await,
        Err(error) => Err(error),
    };
    (result, polls.load(Ordering::Relaxed))
}

#[tokio::test]
async fn shield_s3_stops_reading_an_oversized_chunked_error_body() {
    let (result, polls) = get(StatusCode::BAD_REQUEST, 4).await;
    assert_eq!(polls, 3, "must stop at the first chunk beyond 8192 bytes");
    let reason = result.unwrap_err().to_string();
    assert!(
        reason.contains("S3 error response body exceeds 8192 bytes"),
        "{reason}"
    );
}

#[tokio::test]
async fn shield_s3_preserves_not_found_for_an_oversized_error_body() {
    let (store, polls) = store(StatusCode::NOT_FOUND, 4);
    let id = GrainId::of(b"missing bin");
    let config = super::super::tests::configured("collapse", id, &[], false, false)
        .unwrap()
        .unwrap();
    let shield = ShieldedStore::new(GranaryStore::new(store), config.limits);
    let service =
        GrainService::new(Arc::new(shield), "", TEST_WORKER_THREADS).with_shielded_delivery();
    let request = Request::get(format!("/bin/{}", id.digest_hex()))
        .header(header::RANGE, "bytes=0-3")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let response = service.request_for_test(request).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND, "{response:?}");
    assert_eq!(
        response.headers().get("granary-error").unwrap(),
        "not-found"
    );
    assert_eq!(polls.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn shield_startup_refuses_oversized_s3_error_with_bounded_diagnostic() {
    let (store, polls) = store(StatusCode::BAD_REQUEST, 1024);
    let config = super::super::tests::configured(
        "collapse",
        GrainId::of(b"expected root"),
        &[],
        false,
        false,
    )
    .unwrap()
    .unwrap();
    let reason = config
        .verify_release(GranaryStore::new(store))
        .await
        .unwrap_err();
    assert_eq!(polls.load(Ordering::Relaxed), 3);
    assert!(
        reason.starts_with("GRANARY_SHIELD: release shield-test/1: store"),
        "{reason}"
    );
    assert!(
        reason.contains("S3 error response body exceeds 8192 bytes"),
        "{reason}"
    );
    assert!(
        reason.len() < 1024,
        "diagnostic exceeded its bound: {} bytes",
        reason.len()
    );
}

#[tokio::test]
async fn shield_s3_keeps_small_errors_and_large_successes() {
    let (missing, _) = get(StatusCode::NOT_FOUND, 1).await;
    let error = missing.unwrap_err();
    assert!(matches!(error, object_store::Error::NotFound { .. }));
    let reason = error.to_string();
    assert!(
        reason.contains(std::str::from_utf8(CHUNK).unwrap()),
        "{reason}"
    );
    let (success, _) = get(StatusCode::OK, 4).await;
    assert_eq!(success.unwrap(), CHUNK.repeat(4));
}
