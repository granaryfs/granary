// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Checks conditional writes and times synthetic S3 workloads.

use std::collections::BTreeSet;
use std::env::VarError;
use std::ffi::OsString;
use std::fmt;
use std::future::{Future, poll_fn};
use std::iter::Peekable;
use std::num::NonZeroU32;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use granary_core::rng::{ProcessRng, Rng};
use granary_store::backend::conditions::{
    ConditionError, ConditionReport, DataConditionReport, ProbeTarget, ProbeTargets,
    delete_scratch_objects,
};
use granary_store::http_client::NoRedirectConnector;
use object_store::aws::{AmazonS3, AmazonS3Builder, AmazonS3ConfigKey, S3ConditionalPut};
use object_store::path::Path;
use object_store::{
    ClientConfigKey, ClientOptions, GetOptions, ObjectStore, ObjectStoreExt, PutMode, PutPayload,
    RetryConfig, UpdateVersion,
};
use reqwest::Url;
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

const MAX_SECONDS: u32 = 20;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const RUN_TIMEOUT: Duration = Duration::from_secs(295);
const MAX_SAMPLES: u32 = 32_768;
const WRITE_BYTE_BUDGET: usize = 2 * 1024 * 1024 * 1024;
const SMALL: usize = 4 * 1024;
const LARGE: usize = 1024 * 1024;
const BYTE: u8 = 0x5a;
const COMMAND: &str = "cargo run --locked -p granary-store --example storage_times --";
const ERROR_JSON: &str = r#"{"error":true}"#;
const HELP: &str = "\
Usage: cargo run --locked -p granary-store --example storage_times -- --prefix PREFIX [OPTIONS]

  --prefix PREFIX      Required prefix you choose in a scratch bucket
  --endpoint URL       S3 endpoint with path-style addressing for MinIO or S3 (defaults to GRANARY_STORE_ENDPOINT)
  --bucket BUCKET      Bucket name (defaults to GRANARY_STORE_BUCKET)
  --region REGION      S3 region (defaults to GRANARY_STORE_REGION, AWS_REGION, then us-east-1)
  --seconds N          Target seconds per row, 1–20 (default 20)
  --json               Print one JSON value with timings, cleanup keys or an error status
  --keep               Keep only timing objects and print their prefix
  --help               Show this help

Choose a scratch prefix reserved for this run. The check deletes its objects.
Use an unversioned scratch bucket to avoid retaining historical versions and delete markers.
Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, and AWS_SESSION_TOKEN when needed.

The conditional-write check gets 12 minutes for 100 create rounds and 100 replace
rounds, with a 5-second limit per request and up to 15 seconds for check cleanup.
The 295-second timing budget starts after the check and includes timing setup.

Each sample includes one named operation and can include a repeated or read-back
request. A row stops launching samples at its time limit or at 32,768 samples,
whichever comes first. Large writes also have a per-row byte limit.
The control-read rows include the specified
4 KiB reads before the create. Read samples include consuming and checking the body
or checking the missing response. Concurrent rows run up to 32 at once, and their sample
times start when each task starts. Throughput includes the full row elapsed time.";

#[derive(Debug)]
struct Options {
    endpoint: Url,
    bucket: String,
    region: String,
    prefix: Path,
    seconds: u32,
    json: bool,
    keep: bool,
}

#[derive(PartialEq, Eq)]
enum OptionName {
    Endpoint,
    Bucket,
    Region,
    Prefix,
    Seconds,
    Json,
    Keep,
}

impl OptionName {
    /// Recognizes the option names accepted by the argument parser.
    fn parse(name: &str) -> Option<Self> {
        match name {
            "--endpoint" => Some(Self::Endpoint),
            "--bucket" => Some(Self::Bucket),
            "--region" => Some(Self::Region),
            "--prefix" => Some(Self::Prefix),
            "--seconds" => Some(Self::Seconds),
            "--json" => Some(Self::Json),
            "--keep" => Some(Self::Keep),
            _ => None,
        }
    }
}

/// Resolves the target from explicit options and the existing store settings.
fn parse_args(
    args: impl IntoIterator<Item = String>,
    setting: impl Fn(&str) -> Option<String>,
) -> Result<Option<Options>, String> {
    let args: Vec<_> = args.into_iter().collect();
    if args.iter().any(|arg| arg == "--help") {
        return Ok(None);
    }
    let mut args = args.into_iter().peekable();
    let mut endpoint = None;
    let mut bucket = None;
    let mut region = None;
    let mut prefix = None;
    let mut seconds = None;
    let mut json = false;
    let mut keep = false;
    while let Some(arg) = args.next() {
        let (arg, value) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(name, value)| (name, Some(value)));
        let slot = match OptionName::parse(arg) {
            Some(OptionName::Json) if !json && value.is_none() => {
                json = true;
                continue;
            }
            Some(OptionName::Keep) if !keep && value.is_none() => {
                keep = true;
                continue;
            }
            Some(OptionName::Endpoint) => &mut endpoint,
            Some(OptionName::Bucket) => &mut bucket,
            Some(OptionName::Region) => &mut region,
            Some(OptionName::Prefix) => &mut prefix,
            Some(OptionName::Seconds) => &mut seconds,
            Some(OptionName::Json | OptionName::Keep) if value.is_some() => {
                return Err(format!("option {arg} takes no value"));
            }
            Some(OptionName::Json | OptionName::Keep) => {
                return Err(format!("option {arg} was repeated"));
            }
            None => {
                if arg.starts_with("--")
                    && arg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(format!("unknown option {arg}"));
                }
                return Err("unexpected argument after the example name".to_owned());
            }
        };
        if slot.is_some() {
            return Err(format!("option {arg} was repeated"));
        }
        *slot = Some(read_option_value(arg, value, &mut args)?);
    }

    let seconds = match seconds {
        Some(value) => value
            .parse::<u32>()
            .ok()
            .filter(|seconds| (1..=MAX_SECONDS).contains(seconds))
            .ok_or("--seconds must be an integer from 1 to 20")?,
        None => MAX_SECONDS,
    };
    let prefix = prefix.ok_or("--prefix must name a scratch prefix")?;
    if prefix.starts_with('/') {
        let corrected = prefix.trim_start_matches('/');
        if parse_prefix(corrected.to_owned()).is_ok() {
            return Err(format!(
                "--prefix must be relative. Give --prefix={corrected} in the same command"
            ));
        }
        return Err("--prefix must name a valid, nonempty relative scratch prefix".to_owned());
    }
    let prefix = parse_prefix(prefix)?;
    let endpoint = endpoint
        .or_else(|| setting("GRANARY_STORE_ENDPOINT"))
        .ok_or("set GRANARY_STORE_ENDPOINT or supply --endpoint")?;
    let endpoint = parse_endpoint(&endpoint)?;
    let bucket = bucket
        .or_else(|| setting("GRANARY_STORE_BUCKET"))
        .ok_or("supply --bucket or set GRANARY_STORE_BUCKET")?;
    validate_bucket(&bucket)?;
    let region = region
        .or_else(|| setting("GRANARY_STORE_REGION").filter(|name| !name.is_empty()))
        .or_else(|| setting("AWS_REGION").filter(|name| !name.is_empty()))
        .unwrap_or_else(|| "us-east-1".to_owned());
    if !region
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("--region must contain only letters, digits or hyphens".to_owned());
    }
    Ok(Some(Options {
        endpoint,
        bucket,
        region,
        prefix,
        seconds,
        json,
        keep,
    }))
}

/// Takes a value inline or from the next argument without consuming a known option.
fn read_option_value(
    name: &str,
    inline: Option<&str>,
    args: &mut Peekable<impl Iterator<Item = String>>,
) -> Result<String, String> {
    inline
        .map(str::to_owned)
        .or_else(|| {
            args.next_if(|value| {
                if OptionName::parse(name) == Some(OptionName::Prefix) {
                    let next = value
                        .split_once('=')
                        .map_or(value.as_str(), |(name, _)| name);
                    OptionName::parse(next).is_none()
                } else {
                    !value.starts_with("--")
                }
            })
        })
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("option {name} needs a value"))
}

/// Parses a nonempty scratch prefix with characters safe to report in text and JSON.
fn parse_prefix(raw_prefix: String) -> BenchResult<Path> {
    if !raw_prefix
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-_./".contains(&byte))
    {
        return Err(
            "--prefix must contain only letters, digits, hyphens, underscores, dots or slashes",
        );
    }
    Path::parse(raw_prefix)
        .ok()
        .filter(|path| !path.is_root())
        .ok_or("--prefix must name a valid, nonempty scratch prefix")
}

/// Parses a path-style endpoint without request credentials or URL decorations.
fn parse_endpoint(endpoint: &str) -> BenchResult<Url> {
    // This example belongs to a crate without a granary-net dependency.
    // Check the raw authority because URL parsing discards empty userinfo.
    let authority = endpoint
        .split_once("://")
        .and_then(|(_, rest)| rest.split(['/', '?', '#']).next());
    Url::parse(endpoint)
        .ok()
        .filter(|_| {
            authority.is_some_and(|authority| !authority.is_empty() && !authority.contains('@'))
                && !endpoint
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        })
        .filter(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        })
        .ok_or("--endpoint must be an HTTP or HTTPS URL without credentials, query or fragment")
}

/// Checks an S3 general-purpose bucket name before using it as a URL segment.
fn validate_bucket(bucket: &str) -> BenchResult<()> {
    if !(3..=63).contains(&bucket.len())
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        || bucket.starts_with(['-', '.'])
        || bucket.ends_with(['-', '.'])
        || bucket.contains("..")
        || bucket.parse::<std::net::Ipv4Addr>().is_ok()
        || ["xn--", "sthree-", "amzn-s3-demo-"]
            .iter()
            .any(|prefix| bucket.starts_with(prefix))
        || ["-s3alias", "--ol-s3", "--x-s3", "--table-s3", "--xa-s3"]
            .iter()
            .any(|suffix| bucket.ends_with(suffix))
    {
        return Err(
            "--bucket must be an S3 bucket name of 3 to 63 characters using lowercase letters, digits, dots or hyphens",
        );
    }
    Ok(())
}

/// Reads one named setting without sweeping the process environment.
fn setting(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|value| !value.is_empty())
}

/// Configures a path-style S3 client using explicit credentials and refusing redirects.
fn s3_client(
    options: &Options,
    setting: impl Fn(&str) -> Result<String, VarError>,
) -> BenchResult<AmazonS3Builder> {
    let access_key = setting("AWS_ACCESS_KEY_ID")
        .ok()
        .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
        .ok_or("set AWS_ACCESS_KEY_ID to a nonempty key without control characters")?;
    let secret_key = setting("AWS_SECRET_ACCESS_KEY")
        .ok()
        .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
        .ok_or("set AWS_SECRET_ACCESS_KEY to a nonempty key without control characters")?;
    let token = match setting("AWS_SESSION_TOKEN") {
        Ok(value) if !value.is_empty() => Some(value),
        Ok(_) | Err(VarError::NotPresent) => None,
        Err(VarError::NotUnicode(_)) => return Err("AWS_SESSION_TOKEN must be Unicode"),
    };
    if token.as_ref().is_some_and(|value| {
        value.chars().any(char::is_control)
            || reqwest::header::HeaderValue::from_str(value).is_err()
    }) {
        return Err("AWS_SESSION_TOKEN must contain no control characters");
    }
    let mut builder = AmazonS3Builder::new()
        .with_http_connector(NoRedirectConnector)
        .with_endpoint(options.endpoint.as_str())
        .with_bucket_name(&options.bucket)
        .with_region(&options.region)
        .with_virtual_hosted_style_request(false)
        .with_disable_bulk_delete(true)
        .with_conditional_put(S3ConditionalPut::ETagMatch)
        .with_client_options(
            ClientOptions::default()
                .with_timeout(REQUEST_TIMEOUT)
                .with_allow_http(options.endpoint.scheme() == "http"),
        )
        .with_retry(RetryConfig {
            retry_timeout: REQUEST_TIMEOUT,
            ..RetryConfig::default()
        })
        .with_access_key_id(access_key)
        .with_secret_access_key(secret_key);
    if let Some(token) = token {
        builder = builder.with_token(token);
    }
    Ok(builder)
}

/// Selects a nearest-rank percentile from an already sorted sample.
fn quantile(sorted: &[Duration], percent: usize) -> Option<Duration> {
    if !(1..=100).contains(&percent) {
        return None;
    }
    let rank = sorted.len().checked_mul(percent)?.div_ceil(100);
    sorted.get(rank.checked_sub(1)?).copied()
}

/// Reads the measurement clock at the edge of the example.
#[expect(
    clippy::disallowed_methods,
    reason = "the example measures elapsed time on the runtime's monotonic clock"
)]
fn now() -> Instant {
    Instant::now()
}

#[derive(Clone, Copy)]
enum ControlPoll {
    None,
    One,
    TwoSerial,
    TwoParallel,
}

#[derive(Clone, Copy)]
enum Work {
    Create(usize, ControlPoll),
    Replace,
    Range,
    Missing,
}

struct Row {
    name: &'static str,
    work: Work,
    width: u32,
}

const ROWS: [Row; 13] = [
    Row {
        name: "create_1_kib",
        work: Work::Create(1024, ControlPoll::None),
        width: 1,
    },
    Row {
        name: "create_64_kib",
        work: Work::Create(64 * 1024, ControlPoll::None),
        width: 1,
    },
    Row {
        name: "create_1_mib",
        work: Work::Create(LARGE, ControlPoll::None),
        width: 1,
    },
    Row {
        name: "create_256_kib",
        work: Work::Create(256 * 1024, ControlPoll::None),
        width: 1,
    },
    Row {
        name: "create_4_kib",
        work: Work::Create(SMALL, ControlPoll::None),
        width: 1,
    },
    Row {
        name: "create_4_kib_after_1_read",
        work: Work::Create(SMALL, ControlPoll::One),
        width: 1,
    },
    Row {
        name: "create_4_kib_after_2_serial_reads",
        work: Work::Create(SMALL, ControlPoll::TwoSerial),
        width: 1,
    },
    Row {
        name: "create_4_kib_after_2_parallel_reads",
        work: Work::Create(SMALL, ControlPoll::TwoParallel),
        width: 1,
    },
    Row {
        name: "replace_4_kib",
        work: Work::Replace,
        width: 1,
    },
    Row {
        name: "create_4_kib_up_to_32_at_once",
        work: Work::Create(SMALL, ControlPoll::None),
        width: 32,
    },
    Row {
        name: "range_4_kib_from_1_mib",
        work: Work::Range,
        width: 1,
    },
    Row {
        name: "range_4_kib_from_1_mib_up_to_32_at_once",
        work: Work::Range,
        width: 32,
    },
    Row {
        name: "missing_read",
        work: Work::Missing,
        width: 1,
    },
];

struct Fixtures {
    controls: [Path; 2],
    replace: Path,
    large: Path,
    missing: Path,
}

struct Measurement {
    name: &'static str,
    count: usize,
    elapsed: Duration,
    middle: Duration,
    p95: Duration,
    p99: Duration,
    largest: Duration,
}

type BenchResult<T> = Result<T, &'static str>;

#[derive(Default)]
struct ScratchWrites {
    pending: BTreeSet<Path>,
    may_appear_later: BTreeSet<Path>,
}

/// Checks a uniform payload without accumulating a response buffer.
async fn read_fixture(
    store: &dyn ObjectStore,
    path: &Path,
    size: usize,
    byte: u8,
    ranged: bool,
) -> BenchResult<UpdateVersion> {
    let range = 0..(size as u64);
    timeout(REQUEST_TIMEOUT, async {
        let options = GetOptions::new().with_range(ranged.then_some(range.clone()));
        let result = store
            .get_opts(path, options)
            .await
            .map_err(|_| "fixture read failed")?;
        if result.range != range {
            return Err("fixture read returned an unexpected range");
        }
        let revision = UpdateVersion {
            e_tag: result.meta.e_tag.clone(),
            version: result.meta.version.clone(),
        };
        let mut stream = result.into_stream();
        let mut length = 0_usize;
        for _ in 0..=size {
            let Some(chunk) = poll_fn(|cx| stream.as_mut().poll_next(cx)).await else {
                return if length == size {
                    Ok(revision)
                } else {
                    Err("fixture read ended early")
                };
            };
            let chunk = chunk.map_err(|_| "fixture body read failed")?;
            length = length.saturating_add(chunk.len());
            if length > size || chunk.iter().any(|observed| *observed != byte) {
                return Err("fixture read returned unexpected bytes");
            }
        }
        Err("fixture read returned too many chunks")
    })
    .await
    .map_err(|_| "fixture read timed out")?
}

/// Reads the selected controls before issuing the timed create.
#[expect(
    clippy::disallowed_methods,
    reason = "the standalone example owns and drains the concurrent control read"
)]
async fn read_controls(
    store: &AmazonS3,
    [first, second]: &[Path; 2],
    poll: ControlPoll,
) -> BenchResult<()> {
    let first = read_fixture(store, first, SMALL, BYTE, false);
    match poll {
        ControlPoll::None => {}
        ControlPoll::One => {
            first.await?;
        }
        ControlPoll::TwoSerial => {
            first.await?;
            read_fixture(store, second, SMALL, BYTE, false).await?;
        }
        ControlPoll::TwoParallel => {
            let mut tasks = JoinSet::new();
            let (store, second) = (store.clone(), second.clone());
            tasks.spawn(async move { read_fixture(&store, &second, SMALL, BYTE, false).await });
            let first_result = first.await;
            tasks
                .join_next()
                .await
                .and_then(Result::ok)
                .ok_or("a concurrent control read failed")??;
            first_result?;
        }
    }
    Ok(())
}

/// Confirms that the missing-read request returned the expected store error.
async fn read_missing(store: &dyn ObjectStore, path: &Path) -> BenchResult<()> {
    match timeout(REQUEST_TIMEOUT, store.get(path)).await {
        Ok(Err(object_store::Error::NotFound { .. })) => Ok(()),
        Ok(Ok(_)) => Err("the missing name returned an object"),
        Ok(Err(_)) => Err("the missing read returned an unexpected error"),
        Err(_) => Err("the missing read timed out"),
    }
}

/// Stores a scratch object and reports whether its revision came directly from PUT.
async fn put(
    store: &dyn ObjectStore,
    writes: &Mutex<ScratchWrites>,
    path: &Path,
    payload: PutPayload,
    byte: u8,
    mode: PutMode,
) -> BenchResult<(UpdateVersion, bool)> {
    let size = payload.content_length();
    let create = mode == PutMode::Create;
    let fresh = writes.lock().await.pending.insert(path.clone());
    let failure = if create {
        "conditional create failed"
    } else {
        "conditional replace failed"
    };
    let response = timeout(REQUEST_TIMEOUT, store.put_opts(path, payload, mode.into())).await;
    let acknowledged = matches!(response, Ok(Ok(_)));
    let revision = match response {
        Ok(Ok(result)) => result.into(),
        response => {
            if matches!(
                response,
                Err(_) | Ok(Err(object_store::Error::Generic { .. }))
            ) {
                writes.lock().await.may_appear_later.insert(path.clone());
            }
            match read_fixture(store, path, size, byte, false).await {
                Ok(revision) => revision,
                Err(error) => {
                    if create
                        && fresh
                        && matches!(response, Ok(Err(object_store::Error::AlreadyExists { .. })))
                        && matches!(
                            error,
                            "fixture read returned unexpected bytes"
                                | "fixture read returned an unexpected range"
                        )
                    {
                        writes.lock().await.pending.remove(path);
                    }
                    return Err(if response.is_err() {
                        "a storage request timed out"
                    } else {
                        failure
                    });
                }
            }
        }
    };
    if revision.e_tag.as_deref().is_none_or(str::is_empty) {
        return Err("conditional write returned no ETag for S3");
    }
    Ok((revision, acknowledged))
}

/// Creates a timing object and requires an acknowledged `ETag` for the first sample.
async fn put_timed_create(
    store: &dyn ObjectStore,
    writes: &Mutex<ScratchWrites>,
    dir: &Path,
    index: u32,
    payload: &PutPayload,
    first_sample: bool,
) -> BenchResult<()> {
    let path = dir.clone().join(format!("{index:020}"));
    let first = put(store, writes, &path, payload.clone(), BYTE, PutMode::Create).await;
    if first_sample && !matches!(first, Ok((_, true))) {
        let retry = dir.clone().join("first-create-retry");
        let result = put(
            store,
            writes,
            &retry,
            payload.clone(),
            BYTE,
            PutMode::Create,
        )
        .await;
        if !matches!(result, Ok((_, true))) {
            return Err("write returned no usable revision");
        }
    } else {
        first?;
    }
    Ok(())
}

/// Runs a timed row up to its launch deadline and sample limit.
async fn measure(
    store: &AmazonS3,
    prefix: &Path,
    fixtures: &Fixtures,
    writes: &Arc<Mutex<ScratchWrites>>,
    mut revision: UpdateVersion,
    row: &Row,
    budget: Duration,
) -> BenchResult<Measurement> {
    let dir = prefix.clone().join(row.name);
    let (payload, limit) = match row.work {
        Work::Create(size, _) => (
            PutPayload::from(vec![BYTE; size]),
            MAX_SAMPLES.min(u32::try_from(WRITE_BYTE_BUDGET / size).unwrap_or(u32::MAX)),
        ),
        _ => (PutPayload::default(), MAX_SAMPLES),
    };
    let replace_bodies = [
        (PutPayload::from_static(&[0; SMALL]), 0),
        (PutPayload::from_static(&[BYTE; SMALL]), BYTE),
    ];
    let start = now();
    let deadline = start + budget;
    let mut samples = Vec::new();
    if row.width > 1 {
        samples = measure_concurrent(row.width, limit, deadline, |index| {
            let store = store.clone();
            let payload = payload.clone();
            let path = if matches!(row.work, Work::Range) {
                fixtures.large.clone()
            } else {
                dir.clone().join(format!("{index:020}"))
            };
            let writes = Arc::clone(writes);
            let work = row.work;
            async move {
                if matches!(work, Work::Range) {
                    read_fixture(&store, &path, SMALL, BYTE, true).await?;
                } else {
                    put(&store, &writes, &path, payload, BYTE, PutMode::Create).await?;
                }
                Ok(())
            }
        })
        .await?;
    } else {
        for index in 0..limit {
            if now() >= deadline && !samples.is_empty() {
                break;
            }
            let started = now();
            match row.work {
                Work::Create(_, poll) => {
                    read_controls(store, &fixtures.controls, poll).await?;
                    put_timed_create(
                        store,
                        writes,
                        &dir,
                        index,
                        &payload,
                        index == 0 && row.name == ROWS[0].name,
                    )
                    .await?;
                }
                Work::Replace => {
                    let [even, odd] = &replace_bodies;
                    let (body, byte) = if index % 2 == 0 { even } else { odd };
                    revision = put(
                        store,
                        writes,
                        &fixtures.replace,
                        body.clone(),
                        *byte,
                        PutMode::Update(revision),
                    )
                    .await?
                    .0;
                }
                Work::Range => {
                    read_fixture(store, &fixtures.large, SMALL, BYTE, true).await?;
                }
                Work::Missing => read_missing(store, &fixtures.missing).await?,
            }
            samples.push(now().saturating_duration_since(started));
        }
    }
    let elapsed = now().saturating_duration_since(start);
    samples.sort_unstable();
    let required = |percent| quantile(&samples, percent).ok_or("a timing row has no samples");
    Ok(Measurement {
        name: row.name,
        count: samples.len(),
        elapsed,
        middle: required(50)?,
        p95: required(95)?,
        p99: required(99)?,
        largest: required(100)?,
    })
}

/// Refills the request window after each completion and drains it before returning.
#[expect(
    clippy::disallowed_methods,
    reason = "the standalone benchmark owns and drains its concurrent request window"
)]
async fn measure_concurrent<F>(
    width: u32,
    limit: u32,
    deadline: Instant,
    mut operation: impl FnMut(u32) -> F,
) -> BenchResult<Vec<Duration>>
where
    F: Future<Output = BenchResult<()>> + Send + 'static,
{
    let mut tasks = JoinSet::new();
    let mut index = 0;
    let mut samples = Vec::new();
    let mut result = Ok(());
    loop {
        while result.is_ok()
            && index < limit
            && tasks.len() < width as usize
            && (index == 0 || now() < deadline)
        {
            let future = operation(index);
            index += 1;
            tasks.spawn(async move {
                let started = now();
                future.await?;
                Ok(now().saturating_duration_since(started))
            });
        }
        let Some(finished) = tasks.join_next().await else {
            break;
        };
        match finished {
            Ok(Ok(elapsed)) => samples.push(elapsed),
            Ok(Err(failure)) => result = result.and(Err(failure)),
            Err(_) => result = result.and(Err("a concurrent storage operation failed")),
        }
    }
    result.map(|()| samples)
}

/// Starts the timing budget after the check, its cleanup and late-key notes.
async fn timing_deadline_after_check<T>(
    check: impl Future<Output = Result<T, ConditionError>>,
    report_late_keys: impl AsyncFnOnce(&T),
) -> Result<(T, Instant), ConditionError> {
    let report = check.await?;
    report_late_keys(&report).await;
    Ok((report, now() + RUN_TIMEOUT))
}

/// Prepares fixtures and times the rows within the shared deadline.
async fn measure_all(
    store: &AmazonS3,
    prefix: &Path,
    writes: &Arc<Mutex<ScratchWrites>>,
    seconds: u32,
    deadline: Instant,
) -> BenchResult<Vec<Measurement>> {
    let fixtures = Fixtures {
        controls: [
            prefix.clone().join("control-1"),
            prefix.clone().join("control-2"),
        ],
        replace: prefix.clone().join("replace"),
        large: prefix.clone().join("range-source"),
        missing: prefix.clone().join("missing"),
    };
    for (path, size) in fixtures
        .controls
        .iter()
        .map(|path| (path, SMALL))
        .chain([(&fixtures.large, LARGE)])
    {
        put(
            store,
            writes,
            path,
            vec![BYTE; size].into(),
            BYTE,
            PutMode::Create,
        )
        .await?;
    }
    let (revision, _) = put(
        store,
        writes,
        &fixtures.replace,
        vec![BYTE; SMALL].into(),
        BYTE,
        PutMode::Create,
    )
    .await?;
    let mut results = Vec::with_capacity(ROWS.len());
    for (index, row) in ROWS.iter().enumerate() {
        let remaining = u32::try_from(ROWS.len() - index).map_err(|_| "too many timing rows")?;
        // The last operation can run past its row's launch cutoff. A serial
        // control poll, create and recovery read can consume four request deadlines.
        let available = deadline
            .saturating_duration_since(now())
            .saturating_sub(4 * REQUEST_TIMEOUT)
            / remaining;
        let budget = Duration::from_secs(u64::from(seconds)).min(available);
        if budget.is_zero() {
            return Err("the timing deadline expired");
        }
        results.push(
            measure(
                store,
                prefix,
                &fixtures,
                writes,
                revision.clone(),
                row,
                budget,
            )
            .await?,
        );
    }
    Ok(results)
}

/// Prints completed timings in the requested format or returns the timing failure.
#[expect(
    clippy::cast_precision_loss,
    reason = "counts are capped at 32,768 and throughput is approximate"
)]
fn print_report(
    data: &DataConditionReport,
    control: &ConditionReport,
    rows: BenchResult<&[Measurement]>,
    json: bool,
) -> Result<(), String> {
    let equal = control.equal_bytes_keep_revision;
    let attributed = data
        .own_write_reported_taken_count
        .saturating_add(control.own_write_reported_taken_count);
    let overlapped = data
        .overlapped_round_count
        .saturating_add(control.overlapped_round_count);
    let inconclusive = data
        .inconclusive_round_count
        .saturating_add(control.inconclusive_round_count);
    let rows =
        rows.map_err(|error| format!("{error} (inconclusive race rounds: {inconclusive})"))?;
    if json {
        println!(
            "{{\"equal_bytes_keep_revision\":{equal},\"own_write_reported_taken_count\":{attributed},\"overlapped_round_count\":{overlapped},\"inconclusive_round_count\":{inconclusive},\"rows\":["
        );
    } else {
        println!("Equal bytes keep revision: {equal}");
        println!("Own writes confirmed after a conflict: {attributed}");
        println!("Overlapped race rounds: {overlapped}");
        println!("Inconclusive race rounds: {inconclusive}");
        println!(
            "{:<40} {:>7} {:>11} {:>11} {:>11} {:>11} {:>11}",
            "operation", "count", "p50 (µs)", "p95 (µs)", "p99 (µs)", "max (µs)", "ops/s"
        );
    }
    for (index, row) in rows.iter().enumerate() {
        let Measurement {
            name,
            count,
            elapsed,
            middle,
            p95,
            p99,
            largest,
        } = row;
        let rate = *count as f64 / elapsed.as_secs_f64().max(f64::EPSILON);
        let [middle, p95, p99, largest] =
            [middle, p95, p99, largest].map(|value| value.as_secs_f64() * 1_000_000.0);
        if json {
            // Row names are fixed ASCII literals from ROWS.
            let separator = if index == 0 { "" } else { "," };
            println!(
                "{separator}{{\"operation\":\"{name}\",\"count\":{count},\"elapsed_seconds\":{:.6},\"p50_us\":{middle:.3},\"p95_us\":{p95:.3},\"p99_us\":{p99:.3},\"max_us\":{largest:.3},\"operations_per_second\":{rate:.3}}}",
                elapsed.as_secs_f64()
            );
        } else {
            println!(
                "{name:<40} {count:>7} {middle:>11.3} {p95:>11.3} {p99:>11.3} {largest:>11.3} {rate:>11.3}"
            );
        }
    }
    if json {
        println!("]}}");
    }
    Ok(())
}

/// Formats every late-write key and limits the text preview of cleanup leftovers.
fn scratch_message(prefix: &Path, keys: &BTreeSet<Path>, json: bool, may_appear: bool) -> String {
    if json {
        // These paths contain only validated prefix characters and fixed ASCII names.
        let names: Vec<_> = keys.iter().map(|path| format!("\"{path}\"")).collect();
        let field = if may_appear {
            "may_appear_later"
        } else {
            "remaining"
        };
        format!(
            "{{\"scratch_prefix\":\"{prefix}\",\"{field}_count\":{},\"{field}\":[{}]}}",
            keys.len(),
            names.join(",")
        )
    } else {
        use std::fmt::Write as _;
        let mut message = if may_appear {
            format!(
                "{} scratch keys under {prefix} may appear later",
                keys.len()
            )
        } else {
            format!(
                "Scratch cleanup could not confirm absence of {} keys under {prefix}",
                keys.len()
            )
        };
        let count = if may_appear { keys.len() } else { 10 };
        for path in keys.iter().take(count) {
            let _ = write!(message, "\n{path}");
        }
        message
    }
}

/// Prints late-write keys to stderr when there are any to report.
fn report_late_keys(prefix: &Path, keys: &BTreeSet<Path>, json: bool) {
    if !keys.is_empty() {
        eprintln!("{}", scratch_message(prefix, keys, json, true));
    }
}

/// Collects cleanup messages and visits possible late writes in data-first order.
fn collect_probe_cleanup(
    error: &ConditionError,
    messages: &mut Vec<String>,
    late: &mut impl FnMut(&Path, &BTreeSet<Path>),
) {
    match error {
        ConditionError::DataCheck { check, control } => {
            collect_probe_cleanup(check, messages, late);
            late(&control.scratch_prefix, &control.may_appear_later);
        }
        ConditionError::ControlCheck { check, data } => {
            late(&data.scratch_prefix, &data.may_appear_later);
            collect_probe_cleanup(check, messages, late);
        }
        ConditionError::Observations {
            check,
            prefix,
            may_appear_later,
            ..
        } => {
            late(prefix, may_appear_later);
            collect_probe_cleanup(check, messages, late);
        }
        ConditionError::BothChecks { data, control } => {
            collect_probe_cleanup(data, messages, late);
            collect_probe_cleanup(control, messages, late);
        }
        ConditionError::Cleanup {
            prefix, remaining, ..
        } => messages.push(scratch_message(prefix, remaining, true, false)),
        _ => {}
    }
}

/// Returns cleanup JSON for stdout and appends late-write JSON to the diagnostic.
fn probe_cleanup_json(error: &ConditionError, diagnostic: &mut String) -> Option<String> {
    let mut messages = Vec::new();
    collect_probe_cleanup(error, &mut messages, &mut |prefix, keys| {
        if !keys.is_empty() {
            diagnostic.push('\n');
            diagnostic.push_str(&scratch_message(prefix, keys, true, true));
        }
    });
    match messages.as_slice() {
        [] | [_] => messages.pop(),
        _ => Some(format!("[{}]", messages.join(","))),
    }
}

/// Checks the store, times synthetic rows and settles cleanup even when a row fails.
async fn run(
    options: &Options,
    builder: AmazonS3Builder,
    failure_json: &mut Option<String>,
) -> Result<(), String> {
    let build = |builder: AmazonS3Builder| {
        builder.build().map_err(|_| {
            "could not build the S3 client for --endpoint, --bucket and --region".to_owned()
        })
    };
    let timing = build(builder.clone())?;
    // An adapter retry can hide a committed contender behind a later refusal.
    // A store can close a connection after it refused a write. The next request on
    // that connection would fail, so these clients keep no idle connection.
    // Three 1.5-second connects and their pauses fit within one request budget.
    let client = AmazonS3ConfigKey::Client;
    let checked = builder
        .with_config(client(ClientConfigKey::PoolMaxIdlePerHost), "0")
        .with_config(client(ClientConfigKey::ConnectTimeout), "1s 500ms")
        .with_retry(RetryConfig {
            max_retries: 0,
            ..RetryConfig::default()
        });
    let prefix = options.prefix.clone().join(format!(
        "storage-times-{:016x}",
        ProcessRng::new().next_u64()
    ));
    eprintln!("Scratch prefix: {prefix}");
    let data_prefix = prefix.clone().join("data");
    let control_prefix = prefix.clone().join("control");
    let targets = ProbeTargets {
        data: ProbeTarget {
            first: &build(checked.clone())?,
            second: &build(checked.clone())?,
            cleanup: &build(checked.clone())?,
            prefix: &data_prefix,
        },
        control: ProbeTarget {
            first: &build(checked.clone())?,
            second: &build(checked.clone())?,
            cleanup: &build(checked)?,
            prefix: &control_prefix,
        },
    };
    let rounds =
        NonZeroU32::new(100).ok_or_else(|| "the probe needs at least one round".to_owned())?;
    let (conditions, deadline) =
        timing_deadline_after_check(targets.check_conditional_writes(rounds), async |reports| {
            let conditions = &reports.data;
            let control = &reports.control;
            report_late_keys(
                &conditions.scratch_prefix,
                &conditions.may_appear_later,
                options.json,
            );
            report_late_keys(
                &control.scratch_prefix,
                &control.may_appear_later,
                options.json,
            );
        })
        .await
        .map_err(|error| {
            let mut diagnostic = error.to_string();
            if options.json {
                *failure_json = probe_cleanup_json(&error, &mut diagnostic);
            }
            diagnostic
        })?;
    // Use a separate child so the reported retention prefix contains only timing objects.
    let prefix = prefix.join("timing");
    let writes = Arc::new(Mutex::new(ScratchWrites::default()));
    let measurements = measure_all(&timing, &prefix, &writes, options.seconds, deadline).await;
    let ScratchWrites {
        mut pending,
        may_appear_later,
    } = std::mem::take(&mut *writes.lock().await);
    if options.keep {
        eprintln!("Kept timing objects under {prefix}");
    } else {
        delete_scratch_objects(&timing, &prefix, &mut pending).await;
        if !pending.is_empty() {
            let message = scratch_message(&prefix, &pending, options.json, false);
            if options.json {
                *failure_json = Some(message);
            } else {
                eprintln!("{message}");
            }
        }
    }
    report_late_keys(&prefix, &may_appear_later, options.json);
    if measurements.is_ok() && !options.keep && !pending.is_empty() {
        return Err("the timing scratch cleanup failed".to_owned());
    }
    print_report(
        &conditions.data,
        &conditions.control,
        measurements.as_deref().map_err(|error| *error),
        options.json,
    )
}

/// Converts process arguments without panicking on non-Unicode input.
fn unicode_args(args: impl Iterator<Item = OsString>) -> BenchResult<Vec<String>> {
    args.map(|arg| arg.into_string().map_err(|_| "arguments must be Unicode"))
        .collect()
}

/// Runs the parsed command and reports its final failure diagnostic.
async fn invoke(
    options: &Options,
    builder: BenchResult<AmazonS3Builder>,
    write_stdout: impl FnOnce(fmt::Arguments<'_>),
    report: impl FnOnce(fmt::Arguments<'_>),
) -> ExitCode {
    let mut failure_json = None;
    let result = match builder {
        Ok(builder) => run(options, builder, &mut failure_json).await,
        Err(error) => Err(error.to_owned()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if options.json {
                let json = failure_json.as_deref().unwrap_or(ERROR_JSON);
                write_stdout(format_args!("{json}\n"));
            }
            report(format_args!("{error}\nRun {COMMAND} --help"));
            ExitCode::FAILURE
        }
    }
}

/// Handles help and usage errors before making storage requests.
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let json = args.iter().any(|arg| arg == "--json");
    let options = if args.iter().any(|arg| arg == "--help") {
        Ok(None)
    } else {
        unicode_args(args.into_iter())
            .map_err(str::to_owned)
            .and_then(|args| parse_args(args, setting))
    };
    match options {
        Ok(None) => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        Ok(Some(options)) => {
            invoke(
                &options,
                s3_client(&options, |key| std::env::var(key)),
                |message| print!("{message}"),
                |message| eprintln!("{message}"),
            )
            .await
        }
        Err(error) => {
            if json {
                println!("{ERROR_JSON}");
            }
            eprintln!("{error}. Run {COMMAND} --help");
            ExitCode::from(2)
        }
    }
}
#[cfg(test)]
#[path = "storage_times/tests.rs"]
mod tests;
