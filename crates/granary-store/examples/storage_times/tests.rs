// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use object_store::memory::InMemory;
use tokio::time::timeout_at;

/// A range read consumes 4 KiB, and cleanup preserves unrelated names.
#[tokio::test]
async fn bounded_fixture_read_and_exact_cleanup() {
    let store = InMemory::new();
    let source = Path::from("scratch/run/range-source");
    let unrelated = Path::from("scratch/old-run/range-source");
    for path in [&source, &unrelated] {
        store.put(path, vec![BYTE; LARGE].into()).await.unwrap();
    }
    assert!(
        read_fixture(&store, &source, SMALL, BYTE, true)
            .await
            .is_ok()
    );
    assert!(
        read_fixture(&store, &source, SMALL, BYTE, false)
            .await
            .is_err()
    );
    let prefix = Path::from("scratch/run");
    let adjacent = Path::from("scratch/run-other/source");
    store
        .put(&adjacent, vec![BYTE; SMALL].into())
        .await
        .unwrap();
    let mut pending = BTreeSet::from([source.clone(), unrelated.clone(), adjacent.clone()]);
    delete_scratch_objects(&store, &prefix, &mut pending).await;
    assert_eq!(
        pending,
        BTreeSet::from([unrelated.clone(), adjacent.clone()])
    );
    assert!(store.head(&adjacent).await.is_ok());
    assert!(read_missing(&store, &source).await.is_ok());
    assert!(
        read_fixture(&store, &unrelated, SMALL, BYTE, true)
            .await
            .is_ok()
    );
}

/// Checks rounding and percentile selection on sorted sample populations.
#[test]
fn nearest_rank_percentiles_use_observed_samples() {
    let samples = [1, 2, 3, 4].map(Duration::from_millis);
    assert_eq!(quantile(&samples, 50), Some(Duration::from_millis(2)));
    assert_eq!(quantile(&samples, 95), Some(Duration::from_millis(4)));
    let samples: Vec<_> = (1..=100).map(Duration::from_millis).collect();
    assert_eq!(quantile(&samples, 95), Some(Duration::from_millis(95)));
    assert_eq!(quantile(&samples, 99), Some(Duration::from_millis(99)));
    assert_eq!(quantile(&samples, 100), Some(Duration::from_millis(100)));
    assert_eq!(quantile(&[], 50), None);
    assert_eq!(quantile(&samples, 0), None);
    assert_eq!(quantile(&samples, 101), None);
}

/// Checks store-setting defaults and help without connection settings.
#[test]
fn accepts_help_and_store_settings() {
    assert!(matches!(
        parse_args(["--help".to_owned()], |_| None),
        Ok(None)
    ));
    let options = parse_args(
        ["--prefix", "scratch/probes"].map(str::to_owned),
        |key| match key {
            "GRANARY_STORE_ENDPOINT" => Some("http://127.0.0.1:19187".to_owned()),
            "GRANARY_STORE_BUCKET" => Some("scratch".to_owned()),
            "GRANARY_STORE_REGION" => Some("us-east-1".to_owned()),
            _ => None,
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(options.seconds, 20);
}

/// Checks that invalid input is refused before client construction.
#[test]
fn refuses_wrong_arguments() {
    for bad in [
        &["--unknown"][..],
        &["--seconds"],
        &["--seconds", "0"],
        &["--seconds", "21"],
        &["--seconds", "-1"],
        &["--prefix", "scratch", "--prefix", "other"],
        &["--prefix", "/"],
        &["--prefix", "bad/../scratch"],
        &[
            "--endpoint",
            "http://name:password@localhost",
            "--prefix",
            "scratch",
            "--bucket",
            "scratch",
            "--region",
            "test",
        ],
        &[
            "--endpoint",
            "http://localhost?signature=fake",
            "--prefix",
            "scratch",
            "--bucket",
            "scratch",
            "--region",
            "test",
        ],
    ] {
        assert!(
            parse_args(bad.iter().copied().map(str::to_owned), |_| None).is_err(),
            "{bad:?}"
        );
    }
}

/// Help wins over invalid and trailing options.
#[test]
fn help_wins_anywhere() {
    assert!(matches!(
        parse_args(["--other", "--help", "--prefix"].map(str::to_owned), |_| {
            None
        }),
        Ok(None)
    ));
}

/// A hyphen-prefixed key is valid and the region can come from the client setting.
#[test]
fn accepts_hyphen_prefix_and_default_region() {
    for region in [None, Some("eu-west-1")] {
        let options = parse_args(["--prefix", "-scratch"].map(str::to_owned), |key| {
            match key {
                "GRANARY_STORE_ENDPOINT" => Some("http://localhost"),
                "GRANARY_STORE_BUCKET" => Some("scratch"),
                "AWS_REGION" => region,
                _ => None,
            }
            .map(str::to_owned)
        })
        .unwrap()
        .unwrap();
        assert_eq!(options.region, region.unwrap_or("us-east-1"));
    }
}

/// The parser rejects invalid bucket names and raw userinfo.
#[test]
fn refuses_invalid_bucket_and_empty_userinfo() {
    for (endpoint, bucket) in [
        ("http://localhost", ".."),
        ("http://localhost", "ab"),
        ("http://localhost", "UPPER"),
        ("http://@localhost", "scratch"),
    ] {
        assert!(
            parse_args(
                [
                    "--prefix",
                    "scratch",
                    "--region",
                    "us-east-1",
                    "--endpoint",
                    endpoint,
                    "--bucket",
                    bucket
                ]
                .map(str::to_owned),
                |_| None
            )
            .is_err()
        );
    }
}

/// A missing operand names the option and points to the normal help command.
#[test]
fn names_option_missing_its_value() {
    let error = parse_args(["--bucket"].map(str::to_owned), |_| None).unwrap_err();
    assert!(error.contains("--bucket"));
    assert!(!COMMAND.contains("--offline"));
}

/// A known inline option cannot supply a separate prefix value.
#[test]
fn prefix_before_inline_option_needs_a_value() {
    let error = parse_args(["--prefix", "--bucket=scratch"].map(str::to_owned), |_| {
        None
    })
    .unwrap_err();
    assert_eq!(error, "option --prefix needs a value");
}

/// Credentials containing controls fail before client construction.
#[test]
fn refuses_control_characters_in_credentials() {
    let options = parse_args(
        [
            "--prefix",
            "scratch",
            "--region",
            "us-east-1",
            "--endpoint",
            "http://localhost",
            "--bucket",
            "scratch",
        ]
        .map(str::to_owned),
        |_| None,
    )
    .unwrap()
    .unwrap();
    for invalid in [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    ] {
        let result = s3_client(&options, |name| {
            Ok(if name == invalid {
                "invalid\nvalue"
            } else {
                "synthetic"
            }
            .to_owned())
        });
        assert!(result.unwrap_err().contains(invalid));
    }
}

/// Help describes the scratch scope and the concurrency limit.
#[test]
fn help_names_the_scratch_target_and_sample_contents() {
    assert!(HELP.contains("only timing objects"));
    assert!(HELP.contains("up to 32 at once"));
    assert!(HELP.contains("path-style"));
    assert!(HELP.contains("read-back"));
    assert!(HELP.contains("32,768 samples"));
}

/// The argument reader rejects a leading slash and supplies the relative prefix.
#[test]
fn refuses_absolute_prefix() {
    let error = parse_args(
        [
            "--prefix",
            "/scratch/run",
            "--endpoint",
            "http://localhost",
            "--bucket",
            "scratch",
        ]
        .map(str::to_owned),
        |_| None,
    )
    .unwrap_err();
    assert!(error.contains("--prefix=scratch/run"));
}

#[test]
fn accepts_inline_option_values() {
    let options = parse_args(
        [
            "--prefix=scratch/run",
            "--endpoint=http://localhost",
            "--bucket=scratch",
            "--seconds=1",
        ]
        .map(str::to_owned),
        |_| None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(options.prefix, Path::from("scratch/run"));
    assert_eq!(options.seconds, 1);
}

/// A session token that is present but invalid must not be treated as absent.
#[test]
fn refuses_non_unicode_session_token() {
    let options = parse_args(
        [
            "--prefix",
            "scratch",
            "--endpoint",
            "http://localhost",
            "--bucket",
            "scratch",
        ]
        .map(str::to_owned),
        |_| None,
    )
    .unwrap()
    .unwrap();
    let result = s3_client(&options, |name| {
        if name == "AWS_SESSION_TOKEN" {
            Err(std::env::VarError::NotUnicode(OsString::from("synthetic")))
        } else {
            Ok("synthetic".to_owned())
        }
    });
    assert!(result.unwrap_err().contains("AWS_SESSION_TOKEN"));
}

#[derive(Debug, Clone, Copy)]
struct MissingPutEtag {
    empty: bool,
}

impl MissingPutEtag {
    /// Builds an S3 adapter that uses only the in-process HTTP fixture.
    fn client(empty: bool) -> AmazonS3 {
        AmazonS3Builder::new()
            .with_http_connector(Self { empty })
            .with_bucket_name("scratch")
            .with_skip_signature(true)
            .build()
            .unwrap()
    }
}

impl object_store::client::HttpConnector for MissingPutEtag {
    fn connect(&self, _: &ClientOptions) -> object_store::Result<object_store::client::HttpClient> {
        Ok(object_store::client::HttpClient::new(*self))
    }
}

impl object_store::client::HttpService for MissingPutEtag {
    // The timed PUT has a missing or empty ETag. GET returns the fixture with an ETag.
    fn call<'a, 'f>(
        &'a self,
        request: object_store::client::HttpRequest,
    ) -> std::pin::Pin<
        Box<
            dyn Future<
                    Output = Result<
                        object_store::client::HttpResponse,
                        object_store::client::HttpError,
                    >,
                > + Send
                + 'f,
        >,
    >
    where
        'a: 'f,
        Self: 'f,
    {
        use object_store::client::HttpResponse;
        Box::pin(async move {
            let timed = request.uri().path().contains("/create_1_kib/");
            let size = if timed {
                1024
            } else if request.uri().path().ends_with("/range-source") {
                LARGE
            } else {
                SMALL
            };
            if request.method() == reqwest::Method::PUT {
                let mut response = HttpResponse::new(Vec::new().into());
                if !timed {
                    response
                        .headers_mut()
                        .insert("etag", "\"fixture\"".parse().unwrap());
                } else if self.empty {
                    response.headers_mut().insert("etag", "".parse().unwrap());
                }
                Ok(response)
            } else {
                let mut response = HttpResponse::new(vec![BYTE; size].into());
                let headers = response.headers_mut();
                headers.insert("etag", "\"fixture\"".parse().unwrap());
                headers.insert(
                    "last-modified",
                    "Tue, 01 Dec 2026 00:00:00 GMT".parse().unwrap(),
                );
                headers.insert("content-length", size.to_string().parse().unwrap());
                Ok(response)
            }
        })
    }
}

/// The first timed create needs a revision from PUT even when GET has one.
#[tokio::test]
async fn first_timed_create_requires_acknowledged_revision() {
    let store = MissingPutEtag::client(false);
    let prefix = Path::from("scratch/timing");
    let writes = Arc::new(Mutex::new(ScratchWrites::default()));
    let error = measure_all(&store, &prefix, &writes, 1, now() + RUN_TIMEOUT)
        .await
        .err()
        .unwrap();
    assert_eq!(error, "write returned no usable revision");
    let row = prefix.join("create_1_kib");
    assert_eq!(
        writes.lock().await.may_appear_later,
        BTreeSet::from([
            row.clone().join("00000000000000000000"),
            row.join("first-create-retry"),
        ])
    );
}

/// An empty `ETag` cannot acknowledge the first timed create.
#[tokio::test]
async fn timed_create_retries_empty_etag() {
    let store = MissingPutEtag::client(true);
    let prefix = Path::from("scratch/timing/create_1_kib");
    let writes = Mutex::new(ScratchWrites::default());
    let payload = PutPayload::from_static(&[BYTE; 1024]);
    let error = put_timed_create(&store, &writes, &prefix, 0, &payload, true)
        .await
        .unwrap_err();
    assert_eq!(error, "write returned no usable revision");
    assert_eq!(
        writes.lock().await.pending,
        BTreeSet::from([
            prefix.clone().join("00000000000000000000"),
            prefix.join("first-create-retry"),
        ])
    );
}

/// The adapter can lose a PUT revision even when the body is visible to GET.
#[tokio::test]
async fn create_reads_back_a_lost_response() {
    let store = MissingPutEtag::client(false);
    let path = Path::from("scratch/timing/create_1_kib/test");
    let payload = PutPayload::from_static(&[BYTE; 1024]);
    let writes = Mutex::new(ScratchWrites::default());
    let (revision, acknowledged) = put(&store, &writes, &path, payload, BYTE, PutMode::Create)
        .await
        .unwrap();
    assert_eq!(revision.e_tag.as_deref(), Some("\"fixture\""));
    assert!(!acknowledged);
    assert_eq!(writes.lock().await.may_appear_later, BTreeSet::from([path]));
}

/// A foreign body on a refused create keeps the key out of cleanup.
#[tokio::test]
async fn refused_create_preserves_foreign_fixture() {
    let store = InMemory::new();
    let path = Path::from("scratch/timing/create");
    store
        .put(&path, PutPayload::from_static(&[BYTE; SMALL]))
        .await
        .unwrap();
    let writes = Mutex::new(ScratchWrites::default());
    assert!(
        put(
            &store,
            &writes,
            &path,
            PutPayload::from_static(&[0; SMALL]),
            0,
            PutMode::Create
        )
        .await
        .is_err()
    );
    assert!(writes.lock().await.pending.is_empty());
}

/// Only the text preview of cleanup leftovers is limited to ten names.
#[test]
fn scratch_report_bounds_the_text_preview() {
    let prefix = Path::from("scratch");
    let keys = (0..12)
        .map(|index| prefix.clone().join(format!("{index:02}")))
        .collect();
    for may_appear in [false, true] {
        let text = scratch_message(&prefix, &keys, false, may_appear);
        assert!(text.lines().next().unwrap().contains("12"));
        assert_eq!(
            text.lines().skip(1).count(),
            if may_appear { 12 } else { 10 }
        );
        assert!(text.ends_with(if may_appear {
            "scratch/11"
        } else {
            "scratch/09"
        }));
        let json = scratch_message(&prefix, &keys, true, may_appear);
        assert!(json.contains("\"scratch/11\""));
        assert!(json.contains("\"scratch_prefix\":\"scratch\""));
    }
}

/// A timing failure reports the completed probe's inconclusive rounds.
#[test]
fn reports_inconclusive_rounds_on_timing_failure() {
    let report = ConditionReport {
        equal_bytes_keep_revision: false,
        own_write_reported_taken_count: 0,
        overlapped_round_count: 2,
        inconclusive_round_count: 3,
        scratch_prefix: Path::from("scratch"),
        may_appear_later: BTreeSet::new(),
    };
    for json in [false, true] {
        let error = print_report(&report, Err("timing row failed"), json).unwrap_err();
        assert!(error.contains("timing row failed"));
        assert!(error.contains("inconclusive race rounds: 3"));
    }
}

/// A held first request cannot prevent refilling the other slots.
#[tokio::test]
async fn concurrent_row_refills_before_the_straggler_finishes() {
    let released = std::sync::Arc::new(tokio::sync::Notify::new());
    let deadline = now() + Duration::from_secs(1);
    let samples = timeout_at(
        deadline,
        measure_concurrent(32, 33, deadline, |index| {
            let released = released.clone();
            async move {
                if index == 0 {
                    released.notified().await;
                }
                if index == 32 {
                    released.notify_one();
                }
                Ok(())
            }
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(samples.len(), 33);
}

/// Keys registered for launched work survive dropping the timing window.
#[tokio::test]
async fn cancelled_window_keeps_keys_ready_for_cleanup() {
    let mut pending = BTreeSet::new();
    let deadline = now() + Duration::from_secs(1);
    let result = timeout(
        Duration::ZERO,
        measure_concurrent(32, 32, deadline, |index| {
            pending.insert(Path::from(format!("scratch/timing/{index}")));
            std::future::pending()
        }),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(pending.len(), 32);
}
