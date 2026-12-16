// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! HTTP read routes for signed publications backed by an in-memory store.

use granary_core::{
    hash::GrainId,
    rootstore::{RootStore, format_hint_body, parse_hint_body},
};
use granary_net::http_fixture::{BinRange, bin_id};
use granary_store::backend::GranaryStore;
use http_body_util::Full;
use hyper::{Method, Request, Response, StatusCode, body::Bytes, header::RANGE};
use object_store::memory::InMemory;

fn bad_target() -> Result<Response<Full<Bytes>>, hyper::http::Error> {
    Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .body(Full::new(Bytes::new()))
}

/// Serve the read routes needed to open a committed test publication.
///
/// The fixture returns a miss for the selected volume's hint so callers can
/// exercise max-sequence discovery.
///
/// # Errors
/// Returns an HTTP builder error if the response cannot be constructed.
///
/// # Panics
/// Panics on unexpected requests or inconsistent fixture data.
pub async fn serve_read<B>(
    store: &GranaryStore<InMemory>,
    fixture_volume: &str,
    request: Request<B>,
) -> Result<Response<Full<Bytes>>, hyper::http::Error> {
    assert_eq!(request.method(), Method::GET);
    let path: Vec<_> = request.uri().path().split('/').skip(1).collect();
    let (builder, bytes) = match path.as_slice() {
        ["volume", volume, "hint"] if *volume == fixture_volume => (
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header("granary-error", "not-found"),
            Bytes::new(),
        ),
        ["volume", volume, "max-seq"] => {
            let seq = store
                .max_seq(volume)
                .await
                .unwrap_or_else(|error| panic!("read fixture max-seq: {error}"))
                .unwrap_or(0);
            (Response::builder(), Bytes::from(format_hint_body(seq)))
        }
        ["volume", volume, "root", seq] => {
            let Ok(seq) = parse_hint_body(seq) else {
                return bad_target();
            };
            if let Some(root) = store
                .get_root(volume, seq)
                .await
                .unwrap_or_else(|error| panic!("read fixture root: {error}"))
            {
                (Response::builder(), Bytes::from(root))
            } else {
                (
                    Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .header("granary-error", "not-found"),
                    Bytes::new(),
                )
            }
        }
        ["volume", volume, "meta", id] => (
            Response::builder(),
            Bytes::from(
                store
                    .get_meta(
                        volume,
                        &id.parse::<GrainId>()
                            .unwrap_or_else(|error| panic!("invalid requested grain ID: {error}")),
                    )
                    .await
                    .unwrap_or_else(|error| panic!("read fixture meta: {error}")),
            ),
        ),
        ["bin", digest] => {
            let Ok(id) = bin_id(digest) else {
                return bad_target();
            };
            let range = request
                .headers()
                .get(RANGE)
                .unwrap_or_else(|| panic!("missing Range header"))
                .to_str()
                .unwrap_or_else(|error| panic!("invalid Range header: {error}"));
            let range = BinRange::parse(range).unwrap_or_else(|error| panic!("{error}"));
            let (start, len) = range.extent();
            (
                range.response(),
                Bytes::from(
                    store
                        .get_bin_range(id.digest(), start, len)
                        .await
                        .unwrap_or_else(|error| panic!("read fixture bin: {error}")),
                ),
            )
        }
        _ => panic!("unexpected read request {path:?}"),
    };
    builder.body(Full::new(bytes))
}
