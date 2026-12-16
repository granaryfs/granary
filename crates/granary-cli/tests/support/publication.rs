// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Read routes for the Profile Cat and Explore publication fixtures.

use std::io;

use granary_core::{
    binfmt::BIN_MAX_BYTES,
    hash::GrainId,
    root::VolumeName,
    rootstore::{
        RootStore as _, RootStoreError, format_hint_body, is_reserved_seq, parse_hint_body,
    },
};
use granary_store::backend::GranaryStore;
use http_body_util::{BodyExt as _, Full};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::Bytes,
    header::{CACHE_CONTROL, CONTENT_RANGE, CONTENT_TYPE, HeaderValue, RANGE},
};
use object_store::memory::InMemory;

pub(crate) type Publication = GranaryStore<InMemory>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadRoutes {
    All,
    Content,
}

impl ReadRoutes {
    fn accepts_volume(self, configured: &str, requested: &str) -> bool {
        match self {
            Self::All => VolumeName::from_bytes(requested.as_bytes()).is_ok(),
            Self::Content => requested == configured,
        }
    }
}

enum ContentTarget<'a> {
    Root(&'a str, u64),
    Meta(&'a str, GrainId),
    Bin(GrainId),
}

fn unknown_target() -> io::Result<Response<Full<Bytes>>> {
    identified_error(StatusCode::NOT_FOUND, "unknown-target")
}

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

fn not_found() -> io::Result<Response<Full<Bytes>>> {
    identified_error(StatusCode::NOT_FOUND, "not-found")
}

fn not_found_with_cache_control(policy: &'static str) -> io::Result<Response<Full<Bytes>>> {
    let mut response = not_found()?;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(policy));
    Ok(response)
}

fn internal() -> io::Result<Response<Full<Bytes>>> {
    identified_error(StatusCode::INTERNAL_SERVER_ERROR, "internal")
}

fn read_failure(error: &RootStoreError) -> io::Result<Response<Full<Bytes>>> {
    match error {
        RootStoreError::NotFound => not_found(),
        _ => internal(),
    }
}

fn identified_error(status: StatusCode, token: &'static str) -> io::Result<Response<Full<Bytes>>> {
    Response::builder()
        .status(status)
        .header("granary-error", token)
        .body(Full::new(Bytes::new()))
        .map_err(io::Error::other)
}

fn bin_range(headers: &HeaderMap) -> Option<(u64, u32)> {
    let mut ranges = headers.get_all(RANGE).iter();
    let (Some(range), None) = (ranges.next(), ranges.next()) else {
        return None;
    };
    let (unit, positions) = range.to_str().ok()?.split_once('=')?;
    let (start, end) = positions.split_once('-')?;
    if !unit.eq_ignore_ascii_case("bytes")
        || start.is_empty()
        || ![start, end]
            .into_iter()
            .all(|text| text.as_bytes().iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    // Validate the order even when neither position fits a u64.
    let [first, last] = [start, end].map(|text| text.trim_start_matches('0'));
    if !end.is_empty() && (last.len(), last) < (first.len(), first) {
        return None;
    }
    // An overflowing start reaches the bin ceiling check. An omitted or
    // overflowing end saturates the width for every start below that ceiling.
    let start: u64 = start.parse().unwrap_or(u64::MAX);
    let end: u64 = end.parse().unwrap_or(u64::MAX);
    let len = end.checked_sub(start)?.saturating_add(1);
    Some((start, u32::try_from(len).unwrap_or(u32::MAX)))
}

fn declared_max_extent() -> u32 {
    // check-protocol-constants.py checks this declaration against the shipped server.
    include_str!("../../../../scripts/protocol-constants.tsv")
        .lines()
        .find_map(|line| line.strip_prefix("Limit\tDECLARED_MAX_EXTENT\t"))
        .and_then(|extent| extent.parse().ok())
        .unwrap_or_else(|| panic!("missing or invalid DECLARED_MAX_EXTENT protocol row"))
}

pub(crate) async fn serve_read<B>(
    store: &Publication,
    volume: &str,
    routes: ReadRoutes,
    request: &Request<B>,
) -> io::Result<Response<Full<Bytes>>> {
    if request.uri().query().is_some() {
        return unknown_target();
    }
    assert_eq!(request.method(), Method::GET);
    let path: Vec<_> = request.uri().path().split('/').skip(1).collect();
    match path.as_slice() {
        ["volume", name, "hint"]
            if routes == ReadRoutes::All && routes.accepts_volume(volume, name) =>
        {
            not_found_with_cache_control("no-cache")
        }
        ["volume", name, "max-seq"]
            if routes == ReadRoutes::All && routes.accepts_volume(volume, name) =>
        {
            match store.max_seq(name).await {
                Ok(Some(seq)) if is_reserved_seq(seq) => internal(),
                Ok(Some(seq)) => Response::builder()
                    .header(CACHE_CONTROL, "no-store")
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(Full::new(Bytes::from(format_hint_body(seq))))
                    .map_err(io::Error::other),
                Ok(None) => not_found_with_cache_control("no-store"),
                Err(_) => internal(),
            }
        }
        _ => serve_content_target(store, volume, routes, &path, request.headers()).await,
    }
}

async fn serve_content_target(
    store: &Publication,
    volume: &str,
    routes: ReadRoutes,
    path: &[&str],
    headers: &HeaderMap,
) -> io::Result<Response<Full<Bytes>>> {
    let target = match path {
        ["volume", name, kind, value] if routes.accepts_volume(volume, name) => match *kind {
            "root" => parse_hint_body(value)
                .ok()
                .map(|seq| ContentTarget::Root(name, seq)),
            "meta" => value.parse().ok().map(|id| ContentTarget::Meta(name, id)),
            _ => None,
        },
        ["bin", digest] => format!("blake3:{digest}")
            .parse()
            .ok()
            .map(ContentTarget::Bin),
        _ => None,
    };
    let Some(target) = target else {
        return unknown_target();
    };
    let (builder, bytes) = match target {
        ContentTarget::Root(name, seq) => match store.get_root(name, seq).await {
            Ok(Some(root)) => (Response::builder(), Bytes::from(root)),
            Ok(None) => return not_found(),
            Err(_) => return internal(),
        },
        ContentTarget::Meta(name, id) => match store.get_meta(name, &id).await {
            Ok(bytes) => (Response::builder(), Bytes::from(bytes)),
            Err(error) => return read_failure(&error),
        },
        ContentTarget::Bin(id) => {
            let Some((start, len)) = bin_range(headers) else {
                return identified_error(StatusCode::BAD_REQUEST, "bad-range");
            };
            if start >= BIN_MAX_BYTES {
                return identified_error(StatusCode::RANGE_NOT_SATISFIABLE, "bad-range");
            }
            if len > declared_max_extent() {
                return identified_error(StatusCode::BAD_REQUEST, "extent-too-wide");
            }
            let bytes = match store.get_bin_range(id.digest(), start, len).await {
                Ok(bytes) => bytes,
                Err(error) => return read_failure(&error),
            };
            let Some(end) = u64::try_from(bytes.len())
                .ok()
                .and_then(|width| width.checked_sub(1))
                .and_then(|last| start.checked_add(last))
            else {
                return internal();
            };
            (
                Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(CONTENT_RANGE, format!("bytes {start}-{end}/*")),
                Bytes::from(bytes),
            )
        }
    };
    builder.body(Full::new(bytes)).map_err(io::Error::other)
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
