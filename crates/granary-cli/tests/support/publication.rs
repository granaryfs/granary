// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Publication store and response checks for the Profile Cat and Explore
//! fixtures, which serve reads through the client publication fixture.

use granary_core::hash::GrainId;
use granary_store::backend::GranaryStore;
use http_body_util::{BodyExt as _, Full};
use hyper::{
    Response, StatusCode,
    body::Bytes,
    header::{CONTENT_RANGE, HeaderValue},
};
use object_store::memory::InMemory;

pub(crate) type Publication = GranaryStore<InMemory>;

#[track_caller]
pub(crate) fn assert_error_response(
    response: &Response<Full<Bytes>>,
    status: StatusCode,
    token: &str,
) {
    assert_eq!(response.status(), status);
    assert_eq!(
        response
            .headers()
            .get("granary-error")
            .map(HeaderValue::as_bytes),
        Some(token.as_bytes())
    );
}

pub(crate) async fn populated_bin() -> (Publication, String) {
    let store = Publication::new(InMemory::new());
    let body = b"hello".to_vec();
    let id = GrainId::of(&body);
    assert!(
        store
            .put_bin(id.digest(), body)
            .await
            .unwrap_or_else(|error| panic!("put fixture bin: {error}"))
    );
    (store, format!("/bin/{}", id.digest_hex()))
}

pub(crate) async fn assert_partial_bin_response(
    response: Response<Full<Bytes>>,
    content_range: &str,
    body: &str,
) {
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(response.headers()[CONTENT_RANGE], content_range);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        body
    );
}
