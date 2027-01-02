// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! HTTP read routes for signed publications backed by an in-memory store.

use std::io;

use granary_core::{
    hash::GrainId,
    root::VolumeName,
    rootstore::{RootStore, RootStoreError, format_hint_body, is_reserved_seq, parse_hint_body},
};
use granary_net::http_fixture::{BinRange, bin_id};
use granary_store::backend::GranaryStore;
use http_body_util::Full;
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::Bytes,
    header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue},
};
use object_store::memory::InMemory;

/// The routes a publication fixture serves and how it answers the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadRoutes {
    /// Every read route for any valid volume. A volume with no publication
    /// has no max sequence, and an unknown target is `404 unknown-target`.
    All,
    /// Root, metadata and bin reads for the configured volume only. Head
    /// discovery and every other target are `404 unknown-target`.
    Content,
    /// Every read route for the configured volume, as a mount reads them. The
    /// configured volume reports max sequence zero when it has no publication,
    /// and any other volume or unknown target is `400`.
    Mount,
}

impl ReadRoutes {
    fn accepts_volume(self, configured: &str, requested: &str) -> bool {
        match self {
            Self::All => VolumeName::from_bytes(requested.as_bytes()).is_ok(),
            Self::Content | Self::Mount => requested == configured,
        }
    }

    fn serves_head(self) -> bool {
        self != Self::Content
    }

    fn unknown_target(self) -> io::Result<Response<Full<Bytes>>> {
        match self {
            Self::All | Self::Content => identified_error(StatusCode::NOT_FOUND, "unknown-target"),
            Self::Mount => Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::new()))
                .map_err(io::Error::other),
        }
    }
}

enum ContentTarget<'a> {
    Root(&'a str, u64),
    Meta(&'a str, GrainId),
    Bin(GrainId),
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

fn max_seq_response(seq: u64) -> io::Result<Response<Full<Bytes>>> {
    Response::builder()
        .header(CACHE_CONTROL, "no-store")
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(format_hint_body(seq))))
        .map_err(io::Error::other)
}

/// Serve a `GET` for a committed test publication.
///
/// A hint read on a served route misses, so a client falls back to
/// max-sequence discovery. A query, an invalid volume name or a malformed
/// target is an unknown target, answered as `routes` selects.
///
/// # Errors
/// Returns an error if the response cannot be constructed.
///
/// # Panics
/// Panics if the request method is not `GET`.
pub async fn serve_read<B>(
    store: &GranaryStore<InMemory>,
    volume: &str,
    routes: ReadRoutes,
    request: &Request<B>,
) -> io::Result<Response<Full<Bytes>>> {
    assert_eq!(request.method(), Method::GET);
    if request.uri().query().is_some() {
        return routes.unknown_target();
    }
    let path: Vec<_> = request.uri().path().split('/').skip(1).collect();
    match path.as_slice() {
        ["volume", name, "hint"] if routes.serves_head() && routes.accepts_volume(volume, name) => {
            not_found_with_cache_control("no-cache")
        }
        ["volume", name, "max-seq"]
            if routes.serves_head() && routes.accepts_volume(volume, name) =>
        {
            match store.max_seq(name).await {
                Ok(Some(seq)) if is_reserved_seq(seq) => internal(),
                Ok(Some(seq)) => max_seq_response(seq),
                Ok(None) if routes == ReadRoutes::Mount => max_seq_response(0),
                Ok(None) => not_found_with_cache_control("no-store"),
                Err(_) => internal(),
            }
        }
        _ => serve_content_target(store, volume, routes, &path, request.headers()).await,
    }
}

async fn serve_content_target(
    store: &GranaryStore<InMemory>,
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
        ["bin", digest] => bin_id(digest).ok().map(ContentTarget::Bin),
        _ => None,
    };
    let Some(target) = target else {
        return routes.unknown_target();
    };
    let (builder, bytes) = match target {
        ContentTarget::Root(name, seq) => match store.get_root(name, seq).await {
            Ok(Some(root)) => (Response::builder(), root),
            Ok(None) => return not_found_with_cache_control("no-store"),
            Err(_) => return internal(),
        },
        ContentTarget::Meta(name, id) => match store.get_meta(name, &id).await {
            Ok(bytes) => (Response::builder(), bytes),
            Err(error) => return read_failure(&error),
        },
        ContentTarget::Bin(id) => {
            let range = match BinRange::from_headers(headers) {
                Ok(range) => range,
                Err(refusal) => {
                    let (status, token) = refusal.status_and_token();
                    return identified_error(status, token);
                }
            };
            let (start, len) = range.extent();
            let bytes = match store.get_bin_range(id.digest(), start, len).await {
                Ok(bytes) => bytes,
                Err(error) => return read_failure(&error),
            };
            let Some(builder) = range.response(bytes.len()) else {
                return internal();
            };
            (builder, bytes)
        }
    };
    builder
        .body(Full::new(Bytes::from(bytes)))
        .map_err(io::Error::other)
}
