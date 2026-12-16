// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Object reads for in-memory S3 fixtures.

use std::ops::RangeInclusive;

use hyper::body::Bytes;
use hyper::header::{self, HeaderValue};
use hyper::http::response::Builder;
use hyper::{Response, StatusCode};
use object_store::ObjectStoreExt as _;
use object_store::memory::InMemory;
use object_store::path::Path;

pub(super) async fn get_object(store: &InMemory, key: &str) -> object_store::Result<Option<Bytes>> {
    let Ok(object) = store.get(&Path::from(key)).await else {
        return Ok(None);
    };
    object.bytes().await.map(Some)
}

pub(super) fn parse_range(value: &HeaderValue) -> Option<RangeInclusive<usize>> {
    let (start, end) = value
        .to_str()
        .ok()?
        .strip_prefix("bytes=")?
        .split_once('-')?;
    Some(start.parse().ok()?..=end.parse().ok()?)
}

pub(super) fn object_response(
    mut response: Builder,
    bytes: Bytes,
    range: Option<RangeInclusive<usize>>,
) -> Option<Response<Bytes>> {
    let bytes = if let Some(range) = range {
        let extent = bytes.get(range.clone())?;
        response = response.status(StatusCode::PARTIAL_CONTENT).header(
            header::CONTENT_RANGE,
            format!("bytes {}-{}/{}", range.start(), range.end(), bytes.len()),
        );
        bytes.slice_ref(extent)
    } else {
        bytes
    };
    Some(
        response
            .header(header::CONTENT_LENGTH, bytes.len())
            .body(bytes)
            .unwrap_or_else(|error| panic!("building S3 fixture response: {error}")),
    )
}
