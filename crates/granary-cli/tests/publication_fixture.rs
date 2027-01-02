// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Request grammar for the shared publication fixture.

#![cfg(unix)]

use std::panic::{AssertUnwindSafe, catch_unwind};

use granary_client::mount_test_fixture::{ReadRoutes, serve_read};
use granary_core::{
    binfmt::BIN_MAX_BYTES, hash::GrainId, root::ROOT_MAX_BYTES, rootstore::RootStore as _,
};
use granary_net::http_fixture::loopback_runtime;
use http_body_util::{BodyExt as _, Full};
use hyper::{
    Request, Response, StatusCode,
    body::Bytes,
    header::{CACHE_CONTROL, HeaderValue, RANGE},
};
use object_store::memory::InMemory;

#[expect(dead_code, reason = "the route tests use only publication support")]
mod support;
use support::publication::{
    Publication, assert_error_response, assert_partial_bin_response, populated_bin,
};

#[test]
fn fixture_refuses_unpadded_root_sequence() {
    assert_bad_target("/volume/example/root/1");
}

#[test]
fn fixture_oversized_root_returns_internal_error() {
    let store = Publication::new(InMemory::new());
    loopback_runtime().block_on(async {
        let oversized = vec![0; usize::try_from(ROOT_MAX_BYTES).unwrap() + 1];
        store.put_root("example", 1, oversized).await.unwrap();
        let response = get(&store, "/volume/example/root/00000000000000000001", &[]).await;
        assert_error_response(&response, StatusCode::INTERNAL_SERVER_ERROR, "internal");
    });
}

#[test]
fn fixture_missing_hint_is_not_found_and_no_cache() {
    assert_missing_hint("/volume/example/hint");
}

#[test]
fn fixture_missing_hint_for_another_valid_volume_is_not_found() {
    assert_missing_hint("/volume/other/hint");
}

#[track_caller]
fn assert_missing_hint(path: &str) {
    let store = Publication::new(InMemory::new());
    let response = loopback_runtime().block_on(get(&store, path, &[]));
    assert_error_response(&response, StatusCode::NOT_FOUND, "not-found");
    assert_eq!(
        response.headers().get(CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-cache"))
    );
}

#[test]
fn fixture_refuses_uppercase_bin_digest() {
    assert_bad_target(&format!("/bin/{}", "AB".repeat(32)));
}

#[test]
fn fixture_refuses_malformed_metadata_id() {
    assert_unknown_target("/volume/example/meta/invalid", &[]);
}

#[test]
fn fixture_missing_metadata_returns_not_found() {
    let store = Publication::new(InMemory::new());
    let id = GrainId::of(b"missing metadata");
    let response =
        loopback_runtime().block_on(get(&store, &format!("/volume/example/meta/{id}"), &[]));
    assert_error_response(&response, StatusCode::NOT_FOUND, "not-found");
}

#[test]
fn fixture_refuses_invalid_max_seq_volume() {
    assert_unknown_target("/volume/BAD/max-seq", &[]);
}

#[test]
fn fixture_empty_max_seq_and_missing_root_are_not_found_and_no_store() {
    let store = Publication::new(InMemory::new());
    for path in [
        "/volume/example/max-seq",
        "/volume/example/root/00000000000000000001",
    ] {
        let response = loopback_runtime().block_on(get(&store, path, &[]));
        assert_error_response(&response, StatusCode::NOT_FOUND, "not-found");
        assert_eq!(
            response.headers().get(CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store")),
            "{path}"
        );
    }
}

#[test]
fn content_fixture_refuses_max_seq_for_its_configured_volume() {
    let store = Publication::new(InMemory::new());
    loopback_runtime().block_on(async {
        store
            .put_root("example", 1, b"example root".to_vec())
            .await
            .unwrap();
        let request = get_request("/volume/example/max-seq", &[]);
        let response = serve_read(&store, "example", ReadRoutes::Content, &request)
            .await
            .unwrap();
        assert_error_response(&response, StatusCode::NOT_FOUND, "unknown-target");
    });
}

#[test]
fn fixture_reads_root_and_metadata_for_the_requested_volume() {
    let store = Publication::new(InMemory::new());
    loopback_runtime().block_on(async {
        let root = b"other root";
        let metadata = b"other metadata";
        let id = GrainId::of(metadata);
        store
            .put_root("example", 1, b"example root".to_vec())
            .await
            .unwrap();
        store
            .put_root("example", 2, b"example second root".to_vec())
            .await
            .unwrap();
        store.put_root("other", 1, root.to_vec()).await.unwrap();
        assert!(
            store
                .put_meta("other", &id, metadata.to_vec())
                .await
                .unwrap()
        );

        let seq = "00000000000000000001";
        for (path, expected) in [
            ("/volume/other/max-seq".to_owned(), seq.as_bytes()),
            (format!("/volume/other/root/{seq}"), root.as_slice()),
            (format!("/volume/other/meta/{id}"), metadata.as_slice()),
        ] {
            let response = get(&store, &path, &[]).await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                expected,
                "{path}"
            );
            let response = serve_read(
                &store,
                "example",
                ReadRoutes::Content,
                &get_request(&path, &[]),
            )
            .await
            .unwrap();
            assert_error_response(&response, StatusCode::NOT_FOUND, "unknown-target");
        }
    });
}

#[track_caller]
fn assert_bad_target(path: &str) {
    let ranges = &["bytes=0-0"];
    assert_unknown_target(path, ranges);
    let store = Publication::new(InMemory::new());
    let mount_response =
        loopback_runtime().block_on(serve(&store, ReadRoutes::Mount, path, ranges));
    assert_eq!(mount_response.status(), StatusCode::BAD_REQUEST);
}

#[track_caller]
fn assert_unknown_target(path: &str, ranges: &[&str]) {
    let store = Publication::new(InMemory::new());
    let response = loopback_runtime().block_on(get(&store, path, ranges));
    assert_error_response(&response, StatusCode::NOT_FOUND, "unknown-target");
}

async fn get(store: &Publication, path: &str, ranges: &[&str]) -> Response<Full<Bytes>> {
    serve(store, ReadRoutes::All, path, ranges).await
}

async fn serve(
    store: &Publication,
    routes: ReadRoutes,
    path: &str,
    ranges: &[&str],
) -> Response<Full<Bytes>> {
    serve_read(store, "example", routes, &get_request(path, ranges))
        .await
        .unwrap_or_else(|error| panic!("serve fixture request: {error}"))
}

fn get_request(path: &str, ranges: &[&str]) -> Request<()> {
    let mut request = Request::get(path);
    for range in ranges {
        request = request.header(RANGE, *range);
    }
    request
        .body(())
        .unwrap_or_else(|error| panic!("build fixture request: {error}"))
}

#[test]
fn fixture_refuses_query_bearing_roots() {
    for target in [
        "/volume/example/root/00000000000000000001?q=1",
        "/volume/example/root/00000000000000000001?",
    ] {
        assert_unknown_target(target, &[]);
    }
}

#[test]
fn fixture_panics_on_a_query_bearing_request_that_is_not_a_get() {
    let store = Publication::new(InMemory::new());
    let request = Request::post("/volume/example/root/00000000000000000001?q=1")
        .body(())
        .unwrap();
    let served = catch_unwind(AssertUnwindSafe(|| {
        loopback_runtime().block_on(serve_read(&store, "example", ReadRoutes::All, &request))
    }));
    assert!(served.is_err(), "a POST was served");
}

#[test]
fn fixture_refuses_bin_offsets_at_or_above_the_ceiling() {
    let store = Publication::new(InMemory::new());
    let path = format!("/bin/{}", "ab".repeat(32));
    let last_wide_byte = BIN_MAX_BYTES + u64::from(u32::MAX);
    let first_overflowing_offset = u128::from(u64::MAX) + 1;
    loopback_runtime().block_on(async {
        for range in [
            "bytes=18446744073709551615-18446744073709551615",
            "bytes=18446744073709551616-",
            "bytes=18446744073709551616-18446744073709551617",
            &format!("bytes={BIN_MAX_BYTES}-{BIN_MAX_BYTES}"),
            &format!("bytes={BIN_MAX_BYTES}-{last_wide_byte}"),
            &format!("bytes={BIN_MAX_BYTES}-{first_overflowing_offset}"),
        ] {
            let response = get(&store, &path, &[range]).await;
            assert_error_response(&response, StatusCode::RANGE_NOT_SATISFIABLE, "bad-range");
        }
    });
    // An invalid form takes precedence over the offset ceiling.
    for range in [
        "bytes=18446744073709551616-18446744073709551615",
        "bytes=18446744073709551617-00018446744073709551616",
        "bytes=18446744073709551616-invalid",
    ] {
        assert_bad_range(&[range]);
    }
}

#[test]
fn fixture_bin_content_range_ends_at_the_last_byte_returned() {
    loopback_runtime().block_on(async {
        let (store, path) = populated_bin().await;
        let response = get(&store, &path, &["bytes=2-9"]).await;
        assert_partial_bin_response(response, "bytes 2-4/*", "llo").await;
    });
}

#[test]
fn fixture_refuses_a_bin_range_one_byte_over_the_declared_limit() {
    // The shipped server's declared extent, independent of the fixture's lookup.
    const DECLARED_MAX_EXTENT: u32 = 78_479_383;

    loopback_runtime().block_on(async {
        let (store, path) = populated_bin().await;
        let limit = get(
            &store,
            &path,
            &[&format!("bytes=0-{}", DECLARED_MAX_EXTENT - 1)],
        )
        .await;
        assert_partial_bin_response(limit, "bytes 0-4/*", "hello").await;

        let over = get(&store, &path, &[&format!("bytes=0-{DECLARED_MAX_EXTENT}")]).await;
        assert_error_response(&over, StatusCode::BAD_REQUEST, "extent-too-wide");
    });
}

#[test]
fn fixture_classifies_open_ended_and_wide_bin_ranges_as_extent_too_wide() {
    loopback_runtime().block_on(async {
        let (store, path) = populated_bin().await;
        for range in [
            "bytes=0-18446744073709551616",
            "bytes=0-",
            "BYTES=0001-00018446744073709551616",
            "bytes=0-4294967295",
            "bytes=0-18446744073709551615",
        ] {
            let response = get(&store, &path, &[range]).await;
            assert_error_response(&response, StatusCode::BAD_REQUEST, "extent-too-wide");
        }
    });
}

#[test]
fn fixture_bin_range_at_eof_returns_internal_error() {
    loopback_runtime().block_on(async {
        let (store, path) = populated_bin().await;
        let response = get(&store, &path, &["bytes=5-5"]).await;
        assert_error_response(&response, StatusCode::INTERNAL_SERVER_ERROR, "internal");
    });
}

#[test]
fn fixture_bin_range_for_missing_bin_returns_not_found() {
    let store = Publication::new(InMemory::new());
    let path = format!("/bin/{}", GrainId::of(b"missing").digest_hex());
    let response = loopback_runtime().block_on(get(&store, &path, &["bytes=0-0"]));
    assert_error_response(&response, StatusCode::NOT_FOUND, "not-found");
}

#[test]
fn fixture_refuses_signed_bin_range_numerals() {
    assert_bad_range(&["bytes=+0-10"]);
    assert_bad_range(&["bytes=0-+0"]);
}

#[test]
fn fixture_refuses_repeated_range_fields() {
    assert_bad_range(&["bytes=0-0", "bytes=1-1"]);
}

#[track_caller]
fn assert_bad_range(ranges: &[&str]) {
    loopback_runtime().block_on(async {
        let (store, path) = populated_bin().await;
        let response = get(&store, &path, ranges).await;
        assert_error_response(&response, StatusCode::BAD_REQUEST, "bad-range");
    });
}

#[test]
fn mount_fixture_misses_the_hint_for_head_discovery() {
    let store = Publication::new(InMemory::new());
    let response = loopback_runtime().block_on(serve(
        &store,
        ReadRoutes::Mount,
        "/volume/example/hint",
        &[],
    ));
    assert_error_response(&response, StatusCode::NOT_FOUND, "not-found");
}

#[test]
fn mount_fixture_reports_zero_for_a_volume_with_no_max_seq() {
    let store = Publication::new(InMemory::new());
    loopback_runtime().block_on(async {
        let response = serve(&store, ReadRoutes::Mount, "/volume/example/max-seq", &[]).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "00000000000000000000"
        );
    });
}

#[test]
fn mount_fixture_refuses_a_query_or_an_invalid_volume() {
    let store = Publication::new(InMemory::new());
    loopback_runtime().block_on(async {
        for path in [
            "/volume/example/max-seq?q=1",
            "/volume/BAD/max-seq",
            "/volume/BAD/hint",
        ] {
            let response = serve(&store, ReadRoutes::Mount, path, &[]).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        }
    });
}

#[test]
fn mount_fixture_refuses_a_volume_other_than_the_configured_one() {
    let store = Publication::new(InMemory::new());
    let id = GrainId::of(b"missing metadata");
    loopback_runtime().block_on(async {
        for path in [
            "/volume/other/hint".to_owned(),
            "/volume/other/max-seq".to_owned(),
            "/volume/other/root/00000000000000000001".to_owned(),
            format!("/volume/other/meta/{id}"),
        ] {
            let response = serve(&store, ReadRoutes::Mount, &path, &[]).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        }
    });
}

#[test]
fn mount_fixture_shares_bin_range_checks() {
    loopback_runtime().block_on(async {
        let (store, path) = populated_bin().await;
        let beyond_bin = format!("bytes={BIN_MAX_BYTES}-{BIN_MAX_BYTES}");
        for (ranges, status, token) in [
            (
                &["bytes=0-0", "bytes=1-1"][..],
                StatusCode::BAD_REQUEST,
                "bad-range",
            ),
            (&["bytes=+0-1"], StatusCode::BAD_REQUEST, "bad-range"),
            (&["bytes=0-+1"], StatusCode::BAD_REQUEST, "bad-range"),
            (&["bytes=1-0"], StatusCode::BAD_REQUEST, "bad-range"),
            (&[], StatusCode::BAD_REQUEST, "bad-range"),
            (
                &[beyond_bin.as_str()],
                StatusCode::RANGE_NOT_SATISFIABLE,
                "bad-range",
            ),
            (&["bytes=0-"], StatusCode::BAD_REQUEST, "extent-too-wide"),
        ] {
            let response = serve(&store, ReadRoutes::Mount, &path, ranges).await;
            assert_error_response(&response, status, token);
        }
        let short = serve(&store, ReadRoutes::Mount, &path, &["bytes=2-9"]).await;
        assert_partial_bin_response(short, "bytes 2-4/*", "llo").await;
    });
}
