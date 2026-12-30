// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use granary_store::backend::conditions::check_conditional_writes;
use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpRequest, HttpResponse, HttpService,
};
use object_store::memory::InMemory;
use reqwest::{Method, StatusCode};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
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
                Ok(s3_get_response(vec![BYTE; size]))
            }
        })
    }
}

/// The check, cleanup and late-key notes leave the full budget for timing the writes.
/// The first timed create requires an acknowledged revision.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::disallowed_methods,
    reason = "simulates check, cleanup and late-key output time on the paused Tokio clock"
)]
async fn first_timed_create_requires_acknowledged_revision() {
    let store = MissingPutEtag::client(false);
    let prefix = Path::from("scratch/timing");
    let writes = Arc::new(Mutex::new(ScratchWrites::default()));
    let mut reported_late_keys = false;
    let ((), deadline) = timing_deadline_after_check(
        async {
            tokio::time::sleep(Duration::from_mins(5)).await;
            // The check future stays pending until cleanup finishes.
            tokio::time::sleep(Duration::from_secs(15)).await;
            Ok(())
        },
        async |()| {
            // The caller cannot start timing until the late-key notes have been printed.
            tokio::time::sleep(Duration::from_secs(20)).await;
            reported_late_keys = true;
        },
    )
    .await
    .unwrap();
    assert!(reported_late_keys, "late-key reporting did not finish");
    assert_eq!(
        deadline.saturating_duration_since(now()),
        Duration::from_secs(295)
    );
    let error = measure_all(&store, &prefix, &writes, 1, deadline)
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

/// Timing failures report both ordinary and saturated sums of the probe counts.
#[test]
fn reports_inconclusive_rounds_on_timing_failure() {
    let mut data = DataConditionReport {
        own_write_reported_taken_count: 0,
        overlapped_round_count: u64::MAX,
        inconclusive_round_count: 1,
        scratch_prefix: Path::from("scratch/data"),
        may_appear_later: BTreeSet::new(),
    };
    let control = ConditionReport {
        equal_bytes_keep_revision: false,
        own_write_reported_taken_count: 0,
        overlapped_round_count: 1,
        inconclusive_round_count: 2,
        scratch_prefix: Path::from("scratch/control"),
        may_appear_later: BTreeSet::new(),
    };
    for (count, expected) in [(1, 3), (u64::MAX - 1, u64::MAX)] {
        data.inconclusive_round_count = count;
        for json in [false, true] {
            let error = print_report(&data, &control, Err("timing row failed"), json).unwrap_err();
            assert_eq!(
                error,
                format!("timing row failed (inconclusive race rounds: {expected})")
            );
        }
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

/// Builds a successful S3 GET response with the metadata required by the adapter.
fn s3_get_response(body: Vec<u8>) -> HttpResponse {
    let length = body.len().into();
    let mut response = HttpResponse::new(body.into());
    let headers = response.headers_mut();
    headers.insert("etag", "\"fixture\"".parse().unwrap());
    headers.insert(
        "last-modified",
        "Tue, 01 Dec 2026 00:00:00 GMT".parse().unwrap(),
    );
    headers.insert("content-length", length);
    response
}

/// Records requests by client and simulates an unanswered create and failed cleanup.
#[derive(Clone, Debug, Default)]
struct Requests {
    next: Arc<AtomicUsize>,
    calls: Arc<std::sync::Mutex<Vec<(usize, Method, String)>>>,
    client: usize,
    connect_refusals: usize,
    timeout_after_create: bool,
}

impl HttpConnector for Requests {
    // Assigns a client identity and checks the idle pool and connect timeout settings.
    fn connect(&self, options: &ClientOptions) -> object_store::Result<HttpClient> {
        let client = self.next.fetch_add(1, Ordering::Relaxed);
        assert_eq!(
            options
                .get_config_value(&object_store::ClientConfigKey::PoolMaxIdlePerHost)
                .as_deref(),
            if client == 0 { None } else { Some("0") },
            "unexpected idle pool setting for client {client}"
        );
        let expected = if client == 0 {
            ClientOptions::default()
        } else {
            ClientOptions::default().with_connect_timeout(Duration::from_millis(1500))
        };
        assert_eq!(
            options.get_config_value(&ClientConfigKey::ConnectTimeout),
            expected.get_config_value(&ClientConfigKey::ConnectTimeout),
            "unexpected connect timeout for client {client}"
        );
        Ok(HttpClient::new(Self {
            client,
            ..self.clone()
        }))
    }
}

impl HttpService for Requests {
    // The first create commits before its error, and the cleanup DELETE fails.
    fn call<'a, 'f>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send + 'f>>
    where
        'a: 'f,
        Self: 'f,
    {
        let method = request.method();
        let mut calls = self.calls.lock().unwrap();
        let path = request.uri().path();
        let (parent, name) = path.rsplit_once('/').unwrap();
        let client_calls = calls.iter().filter(|(client, _, _)| *client == self.client);
        let attempts = client_calls.clone().count();
        let repeated = client_calls
            .skip(self.connect_refusals)
            .any(|(_, called, key)| {
                called == method && key.rsplit_once('/').is_some_and(|(p, _)| p == parent)
            });
        calls.push((self.client, method.clone(), path.to_owned()));
        if attempts < self.connect_refusals {
            return Box::pin(std::future::ready(Err(HttpError::new(
                object_store::client::HttpErrorKind::Connect,
                std::io::Error::other("private diagnostic fixture"),
            ))));
        }
        let run = parent.rsplit('/').next().unwrap();
        if self.timeout_after_create && method == Method::PUT && name == "create" && !repeated {
            return Box::pin(std::future::ready(Err(HttpError::new(
                object_store::client::HttpErrorKind::Timeout,
                std::io::Error::from(std::io::ErrorKind::TimedOut),
            ))));
        }
        if method == Method::GET && name == "create" {
            let response = s3_get_response(format!("{run}/original").into_bytes());
            return Box::pin(std::future::ready(Ok(response)));
        }
        let mut response = HttpResponse::new(Vec::new().into());
        *response.status_mut() = match (method, name, repeated) {
            (&Method::PUT | &Method::DELETE, "create", false) => StatusCode::SERVICE_UNAVAILABLE,
            (&Method::PUT, "create", true) => StatusCode::PRECONDITION_FAILED,
            (&Method::GET, _, _) => StatusCode::NOT_FOUND,
            _ => StatusCode::FORBIDDEN,
        };
        Box::pin(std::future::ready(Ok(response)))
    }
}

/// The final connection diagnostic prints only the help command and redacts store details.
#[tokio::test(start_paused = true)]
async fn probe_connection_error_omits_rerun_command() {
    let options = parse_args(
        [
            "--prefix=--json",
            "--endpoint=https://fixture.invalid/private-path-fixture",
            "--bucket=scratch",
        ]
        .map(str::to_owned),
        |_| None,
    )
    .unwrap()
    .unwrap();
    let builder = s3_client(&options, |_| Ok("private-secret-fixture".to_owned()))
        .unwrap()
        .with_http_connector(Requests {
            connect_refusals: usize::MAX,
            ..Requests::default()
        });
    let mut message = String::new();
    let exit = invoke(
        &options,
        Ok(builder),
        |output| panic!("unexpected stdout: {output}"),
        |diagnostic| message = diagnostic.to_string(),
    )
    .await;
    assert_eq!(exit, ExitCode::FAILURE);
    assert!(
        message.contains("check the network and store address"),
        "{message}"
    );
    assert!(!message.contains("private diagnostic fixture"), "{message}");
    assert!(!message.contains("private-secret-fixture"), "{message}");
    assert!(!message.contains("fixture.invalid"), "{message}");
    assert!(!message.contains("private-path-fixture"), "{message}");
    assert_eq!(message.matches("cargo run").count(), 1, "{message}");
    assert!(
        message.ends_with(
            "\nRun cargo run --locked -p granary-store --example storage_times -- --help"
        ),
        "{message}"
    );
}

/// Builds the expected stderr JSON line for one late-write key.
fn expected_late_write_json(prefix: &str, key: &str) -> String {
    format!(
        "{{\"scratch_prefix\":\"{prefix}\",\"may_appear_later_count\":1,\"may_appear_later\":[\"{key}\"]}}"
    )
}

/// Each second contender reads its own scope, and both scopes report cleanup and late writes.
#[tokio::test(start_paused = true)]
async fn probe_clients_send_once_and_cleanup_reports_remaining_keys() {
    let options = parse_args(
        [
            "--prefix=scratch",
            "--endpoint=https://example.invalid",
            "--bucket=scratch",
            "--json",
        ]
        .map(str::to_owned),
        |_| None,
    )
    .unwrap()
    .unwrap();
    let requests = Requests::default();
    let builder = s3_client(&options, |_| Ok("synthetic".to_owned()))
        .unwrap()
        .with_http_connector(requests.clone());
    let mut stdout = String::new();
    let stdout_sink = &mut stdout;
    let mut error = String::new();
    let exit = invoke(
        &options,
        Ok(builder),
        move |output| {
            let stdout_sink = stdout_sink;
            fmt::write(stdout_sink, output).unwrap();
        },
        |diagnostic| error = diagnostic.to_string(),
    )
    .await;
    assert_eq!(exit, ExitCode::FAILURE);
    let calls = requests.calls.lock().unwrap();
    let checked = calls
        .iter()
        .filter(|(_, method, _)| *method != Method::DELETE);
    let deletes: Vec<_> = calls
        .iter()
        .filter(|(_, method, _)| *method == Method::DELETE)
        .collect();
    let puts = checked
        .clone()
        .filter(|(_, method, _)| *method == Method::PUT)
        .count();
    let distinct_cleanup = deletes
        .iter()
        .all(|(client, _, _)| checked.clone().all(|(checked, _, _)| checked != client));
    let has_guidance = error.contains("check scratch delete permissions and store availability");
    assert_eq!(
        (puts, deletes.len(), distinct_cleanup, has_guidance),
        (4, 2, true, true),
        "{calls:?}\n{error}"
    );
    let [data_key, control_key] =
        [("data", 2, 3), ("control", 5, 6)].map(|(scope, reader, cleanup)| {
            let (_, _, path) = deletes
                .iter()
                .find(|(client, _, _)| *client == cleanup)
                .unwrap();
            let key = path.strip_prefix("/scratch/").unwrap();
            assert!(key.split('/').any(|part| part == scope), "{calls:?}");
            assert!(error.lines().any(|line| line == key), "{error}");
            assert_eq!(
                checked
                    .clone()
                    .filter(|(_, method, put)| *method == Method::PUT && put == path)
                    .count(),
                1,
                "{calls:?}"
            );
            let retry = format!("{path}-retry");
            let read_backs: Vec<_> = checked
                .clone()
                .filter(|(client, method, _)| *client == reader && *method == Method::GET)
                .map(|(_, _, key)| key.as_str())
                .collect();
            assert_eq!(
                read_backs,
                [path.as_str(), retry.as_str()],
                "client {reader}: {calls:?}"
            );
            key
        });
    let data_prefix = data_key.strip_suffix("/create").unwrap();
    let control_prefix = control_key.strip_suffix("/create").unwrap();
    let late_writes: Vec<_> = error.lines().filter(|line| line.starts_with('{')).collect();
    assert_eq!(
        late_writes,
        [(data_prefix, data_key), (control_prefix, control_key)]
            .map(|(prefix, key)| expected_late_write_json(prefix, key)),
        "{error}"
    );
    assert_eq!(
        stdout,
        format!(
            concat!(
                "[{{\"scratch_prefix\":\"{0}\",\"remaining_count\":1,\"remaining\":[\"{1}\"]}},",
                "{{\"scratch_prefix\":\"{2}\",\"remaining_count\":1,\"remaining\":[\"{3}\"]}}]\n"
            ),
            data_prefix, data_key, control_prefix, control_key
        )
    );
}

/// A failed check still reports the completed scope's late-write keys as JSON.
#[test]
fn probe_failure_json_reports_completed_scope_late_writes() {
    for (scope, name) in [("data", "create-race-0"), ("control", "replace-race-0")] {
        let prefix = Path::from(format!("scratch/{scope}"));
        let key = prefix.clone().join(name);
        let expected = expected_late_write_json(prefix.as_ref(), key.as_ref());
        let keys = BTreeSet::from([key]);
        let check = Box::new(ConditionError::Failed {
            condition: "fresh create was refused",
            path: Path::from("scratch/failed/create"),
        });
        let error = if scope == "data" {
            ConditionError::ControlCheck {
                check,
                data: Box::new(DataConditionReport {
                    own_write_reported_taken_count: 0,
                    overlapped_round_count: 1,
                    inconclusive_round_count: 0,
                    scratch_prefix: prefix,
                    may_appear_later: keys,
                }),
            }
        } else {
            ConditionError::DataCheck {
                check,
                control: Box::new(ConditionReport {
                    equal_bytes_keep_revision: false,
                    own_write_reported_taken_count: 0,
                    overlapped_round_count: 1,
                    inconclusive_round_count: 0,
                    scratch_prefix: prefix,
                    may_appear_later: keys,
                }),
            }
        };
        let mut diagnostic = error.to_string();
        assert_eq!(probe_cleanup_json(&error, &mut diagnostic), None);
        assert_eq!(diagnostic.lines().last(), Some(expected.as_str()));
    }
}

/// After two refused connections per client, an ambiguous write goes straight to cleanup.
#[tokio::test(start_paused = true)]
async fn probe_stops_on_client_timeout_after_first_create() {
    let options = parse_args(
        [
            "--prefix=scratch",
            "--endpoint=https://example.invalid",
            "--bucket=scratch",
        ]
        .map(str::to_owned),
        |_| None,
    )
    .unwrap()
    .unwrap();
    let requests = Requests {
        connect_refusals: 2,
        timeout_after_create: true,
        ..Requests::default()
    };
    let builder = s3_client(&options, |_| Ok("synthetic".to_owned()))
        .unwrap()
        .with_http_connector(requests.clone());
    let error = run(&options, builder, &mut None).await.unwrap_err();
    let calls = requests.calls.lock().unwrap();
    assert!(error.starts_with("create timed out"), "{error}\n{calls:?}");
    assert_eq!(calls.len(), 16, "{calls:?}");
    for (scope, first, cleanup) in [("data", 1, 3), ("control", 4, 6)] {
        assert_eq!(
            calls
                .iter()
                .filter(|(_, _, path)| path.split('/').any(|part| part == scope))
                .map(|(client, method, _)| (*client, method))
                .collect::<Vec<_>>(),
            [
                (first, &Method::PUT),
                (first, &Method::PUT),
                (first, &Method::PUT),
                (first, &Method::GET),
                (cleanup, &Method::DELETE),
                (cleanup, &Method::DELETE),
                (cleanup, &Method::DELETE),
                (first, &Method::GET)
            ],
            "{calls:?}"
        );
    }
}

#[derive(Clone, Debug, Default)]
struct StalledResolver(Arc<AtomicUsize>);

impl reqwest::dns::Resolve for StalledResolver {
    /// Leaves resolution pending without performing DNS or opening a socket.
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        assert_eq!(name.as_str(), "fixture.invalid");
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(std::future::pending())
    }
}

impl HttpConnector for StalledResolver {
    /// Installs the in-process resolver on a client with a short connect timeout.
    fn connect(&self, _: &ClientOptions) -> object_store::Result<HttpClient> {
        Ok(HttpClient::new(
            reqwest::Client::builder()
                .no_proxy()
                .connect_timeout(Duration::from_millis(100))
                .dns_resolver(Arc::new(self.clone()))
                .build()
                .unwrap(),
        ))
    }
}

/// A real reqwest connect timeout can exhaust all three probe attempts without a socket.
#[tokio::test(start_paused = true)]
async fn probe_retries_typed_connect_timeout() {
    let resolver = StalledResolver::default();
    let store = AmazonS3Builder::new()
        .with_endpoint("https://fixture.invalid")
        .with_bucket_name("scratch")
        .with_region("us-east-1")
        .with_access_key_id("synthetic")
        .with_secret_access_key("synthetic")
        .with_http_connector(resolver.clone())
        .with_retry(RetryConfig {
            max_retries: 0,
            ..RetryConfig::default()
        })
        .build()
        .unwrap();
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("scratch"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    assert_eq!(resolver.0.load(Ordering::Relaxed), 3, "{error:?}");
    assert!(
        matches!(
            error,
            ConditionError::Connect {
                operation: "create",
                attempt_count: 3,
                ..
            }
        ),
        "{error:?}"
    );
}

#[derive(Debug)]
struct LoopbackResolver {
    refused: SocketAddr,
    listening: SocketAddr,
    refusals: usize,
    calls: AtomicUsize,
}

impl reqwest::dns::Resolve for LoopbackResolver {
    /// Supplies one local address per connection so TCP cannot fall back on its own.
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        assert_eq!(name.as_str(), "fixture.invalid");
        let attempt = self.calls.fetch_add(1, Ordering::Relaxed);
        let addr = if attempt < self.refusals {
            self.refused
        } else {
            self.listening
        };
        Box::pin(std::future::ready(Ok(Box::new(std::iter::once(addr)) as _)))
    }
}

#[derive(Clone, Debug)]
struct LoopbackConnector {
    listening: SocketAddr,
    refusals: usize,
}

impl HttpConnector for LoopbackConnector {
    /// Builds an HTTP/1 client with its own sequence of refused connections.
    fn connect(&self, _: &ClientOptions) -> object_store::Result<HttpClient> {
        let resolver = LoopbackResolver {
            // A refused address must have no listener. On macOS a bound
            // but non-listening port can instead leave the connect hanging.
            refused: SocketAddr::from(([127, 0, 0, 1], 1)),
            listening: self.listening,
            refusals: self.refusals,
            calls: AtomicUsize::new(0),
        };
        Ok(HttpClient::new(
            reqwest::Client::builder()
                .no_proxy()
                .http1_only()
                .pool_max_idle_per_host(0)
                .redirect(reqwest::redirect::Policy::none())
                .dns_resolver(Arc::new(resolver))
                .build()
                .unwrap(),
        ))
    }
}

/// Runs the example against a server that records each request after consuming its body.
#[expect(
    clippy::disallowed_methods,
    reason = "drives real loopback connections outside the deterministic simulator"
)]
async fn probe_loopback(refusals: usize, reset_put: bool) -> Vec<(String, String, SocketAddr)> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listening = listener.local_addr().unwrap();
    let endpoint = if refusals == 0 {
        format!("http://{listening}")
    } else {
        "http://fixture.invalid".to_owned()
    };
    let options = parse_args(
        [
            "--prefix=scratch".to_owned(),
            format!("--endpoint={endpoint}"),
            "--bucket=scratch".to_owned(),
        ],
        |_| None,
    )
    .unwrap()
    .unwrap();
    let mut builder = s3_client(&options, |_| Ok("synthetic".to_owned())).unwrap();
    if refusals != 0 {
        builder = builder.with_http_connector(LoopbackConnector {
            listening,
            refusals,
        });
    }
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut serve = pin!(async {
        let mut connections = JoinSet::new();
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let calls = Arc::clone(&calls);
            connections.spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                while stream.read_line(&mut line).await.unwrap() != 0 {
                    let mut parts = line.split_ascii_whitespace();
                    let method = parts.next().unwrap().to_owned();
                    let path = parts.next().unwrap().to_owned();
                    let mut length = 0;
                    loop {
                        line.clear();
                        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                        if line == "\r\n" {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':')
                            && name.eq_ignore_ascii_case("content-length")
                        {
                            length = value.trim().parse().unwrap();
                        }
                    }
                    let body =
                        tokio::io::copy(&mut (&mut stream).take(length), &mut tokio::io::sink())
                            .await
                            .unwrap();
                    assert_eq!(body, length);
                    let status = match method.as_str() {
                        "PUT" => "403 Forbidden",
                        "GET" => "404 Not Found",
                        _ => panic!("unexpected request method {method}"),
                    };
                    let reset = reset_put && method == "PUT";
                    calls.lock().unwrap().push((method, path, peer));
                    if reset {
                        stream.get_ref().set_zero_linger().unwrap();
                        return;
                    }
                    let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
                    stream.write_all(response.as_bytes()).await.unwrap();
                    line.clear();
                }
            });
        }
    });
    let mut failure_json = None;
    let mut probe = pin!(run(&options, builder, &mut failure_json));
    let error = timeout(
        Duration::from_secs(10),
        poll_fn(|cx| {
            let _ = serve.as_mut().poll(cx);
            probe.as_mut().poll(cx)
        }),
    )
    .await
    .unwrap()
    .unwrap_err();
    let calls = std::mem::take(&mut *calls.lock().unwrap());
    assert_probe_puts(&calls, &error);
    calls
}

/// Checks the full PUT count and the permission diagnostic for each destination.
#[track_caller]
fn assert_probe_puts(calls: &[(String, String, SocketAddr)], error: &str) {
    let puts = calls.iter().filter(|(method, _, _)| method == "PUT");
    assert_eq!(puts.clone().count(), 2, "{error}\n{calls:?}");
    for scope in ["data", "control"] {
        let count = puts
            .clone()
            .filter(|(_, path, _)| path.split('/').any(|part| part == scope))
            .count();
        assert_eq!(count, 1, "{scope}: {error}\n{calls:?}");
        assert!(
            error.lines().any(|line| {
                line.split('/').any(|part| part == scope)
                    && line.contains("check scratch permissions")
            }),
            "{scope}: {error}"
        );
    }
}

/// Each first contender sends its PUT and cleanup verification GET on separate sockets.
#[tokio::test]
async fn probe_clients_open_new_connections() {
    let calls = probe_loopback(0, false).await;
    for scope in ["data", "control"] {
        let first_key: Vec<_> = calls
            .iter()
            .filter(|(_, path, _)| {
                path.ends_with("/create") && path.split('/').any(|part| part == scope)
            })
            .map(|(method, _, peer)| (method.as_str(), *peer))
            .collect();
        let [("PUT", put), ("GET", _), ("GET", cleanup_get)] = first_key.as_slice() else {
            panic!("expected a create, its read-back and its cleanup read, saw {calls:?}");
        };
        assert_ne!(
            put, cleanup_get,
            "the first client reused its PUT connection"
        );
    }
}

/// Two real TCP refusals still permit a single HTTP PUT per destination.
#[tokio::test]
async fn probe_retries_refused_tcp_connections() {
    probe_loopback(2, false).await;
}

/// A reset after the peer consumed the PUT is ambiguous and is never resent.
#[tokio::test]
async fn probe_does_not_retry_reset_after_put() {
    probe_loopback(0, true).await;
}
