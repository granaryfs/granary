// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::*;
use hyper::header::CONTENT_RANGE;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[test]
fn refuses_zero_workers() {
    for flag in ["--client-workers", "--server-workers"] {
        assert!(
            parse_args([flag, "0"].into_iter().map(str::to_owned)).is_err(),
            "{flag}"
        );
    }
}

#[test]
fn refuses_window_above_channel_capacity() {
    for window in [tokio::sync::Semaphore::MAX_PERMITS + 1, usize::MAX] {
        assert!(parse_args(["--window".to_owned(), window.to_string()].into_iter()).is_err());
    }
}

#[test]
fn refuses_oversized_bins_before_allocation() {
    for mib in ["257".to_owned(), usize::MAX.to_string()] {
        assert!(parse_args(["--bin-mib".to_owned(), mib].into_iter()).is_err());
    }
}

#[test]
fn encoded_bin_fits_requested_mib() -> TestResult {
    let (bin, index) = build_bin(157, 1)?;
    assert!(!index.is_empty());
    assert!(bin.len() <= 1_048_576, "{}", bin.len());
    Ok(())
}

#[test]
fn protocols_share_each_repetitions_order() -> TestResult {
    let args = parse_args(std::iter::empty())?;
    let mut runs = Vec::new();
    for_each_run(&args, 8, |_, proto, repetition, order| {
        runs.push((proto, repetition, Arc::clone(order)));
        Ok(())
    })?;
    assert_eq!(runs.len(), 9);
    let mut previous = None;
    for (rep, group) in runs.chunks_exact(3).enumerate() {
        let [
            (Proto::H1, a, h1),
            (Proto::H1Idle1, b, idle),
            (Proto::H2, c, h2),
        ] = group
        else {
            return Err("wrong protocol sequence".into());
        };
        assert_eq!([*a, *b, *c], [rep; 3]);
        assert_eq!(h1, idle);
        assert_eq!(h1, h2);
        if rep == 0 {
            assert_eq!(
                h1.as_slice(),
                [7, 0, 1, 6, 4, 5, 3, 2, 2, 6, 5, 7, 1, 4, 0, 3]
            );
        }
        assert_ne!(previous, Some(h1));
        previous = Some(h1);
    }
    Ok(())
}

#[test]
fn protocol_runs_inherit_no_tasks_or_connections() -> TestResult {
    use tokio::io::AsyncWriteExt;

    let mut args = parse_args(std::iter::empty())?;
    args.reps = 2;
    let mut peers = Vec::<tokio::io::DuplexStream>::new();
    for_each_run(&args, 1, |rt, _, _, _| {
        for mut peer in peers.drain(..) {
            assert_eq!(
                rt.client
                    .block_on(peer.write(b"x"))
                    .expect_err("inherited connection")
                    .kind(),
                std::io::ErrorKind::BrokenPipe
            );
        }
        for runtime in [&rt.client, &rt.server] {
            assert_eq!(runtime.metrics().num_alive_tasks(), 0);
            // A detached task owns its connection even after the caller returns.
            let (connection, peer) = tokio::io::duplex(1);
            peers.push(peer);
            runtime.spawn(async move {
                std::future::pending::<()>().await;
                drop(connection);
            });
        }
        Ok(())
    })?;
    assert_eq!(peers.len(), 2);
    Ok(())
}

#[test]
fn even_sample_median_is_lower_rank() {
    assert_eq!(
        latency_ms(&[1_000_000, 2_000_000, 3_000_000, 4_000_000], 50),
        "2.00"
    );
}

#[test]
fn missing_tcp_is_distinct_from_zero() {
    assert_eq!(json_number(delta(None, Some(1))), "null");
    assert_eq!(json_number(delta(Some(1), Some(1))), "0");
    assert_eq!(
        parse_tcp("Tcp: ActiveOpens RetransSegs\nTcp: 1 xx"),
        (Some(1), None)
    );
    assert_ne!(
        parse_tcp(""),
        parse_tcp("Tcp: ActiveOpens RetransSegs\nTcp: 0 0")
    );
}

fn fixture(entry: BinIndexEntry) -> TestResult<Served> {
    Ok(Served {
        addr: "127.0.0.1:18443".parse()?,
        pin: [1; 32],
        url: "invalid uri".into(),
        index: Arc::new(vec![entry]),
    })
}

#[test]
fn cancelled_worker_fails_run() -> TestResult {
    let args = parse_args(std::iter::empty())?;
    let rt = tokio::runtime::Runtime::new()?;
    let served = fixture(range_response()?.0)?;
    let result = measure_run(&rt, &args, Proto::H1, 0, &served, 1, |tasks, _| {
        tasks.spawn(std::future::pending()).abort();
    });
    let error = result.expect_err("cancelled worker returned a row");
    assert!(
        error
            .downcast_ref::<tokio::task::JoinError>()
            .is_some_and(tokio::task::JoinError::is_cancelled)
    );
    Ok(())
}

// Use the summary reader's JSON parser. Its default also accepts bare NaN.
fn check_row(row: &str, checks: &str) -> TestResult {
    let script = format!(
        "import json, sys\nrow = json.loads(sys.argv[1], parse_constant=lambda s: sys.exit(s))\n{checks}"
    );
    let result = std::process::Command::new("python3")
        .args(["-I", "-c", &script, row])
        .output()?;
    assert!(
        result.status.success(),
        "{row}\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}

#[test]
fn corrupt_grain_excluded_from_success_and_latency() -> TestResult {
    let args = parse_args(std::iter::empty())?;
    let rt = tokio::runtime::Runtime::new()?;
    let (mut entry, response) = range_response()?;
    entry.id = GrainId::of(b"wrong");
    let served = fixture(entry)?;
    let row = measure_run(&rt, &args, Proto::H1, 0, &served, 1, |tasks, tx| {
        let tx = tx.clone();
        tasks.spawn(async move {
            let (outcome, body) =
                checked_request(Proto::H1, &entry, std::future::ready(Ok(response))).await;
            tx.send((outcome, body.map(|b| (0, b))))
                .await
                .expect("send sample");
        });
    })?;
    check_row(
        &row,
        r#"
assert row["requests"] == row["verify_failures"] == 1
assert row["ok"] == row["verified_packed_bytes"] == row["verified_unpacked_bytes"] == 0
assert row["lat_ms"] == dict(p50=None, p90=None, p99=None, max=None)
assert row["errors"] == {}
"#,
    )
}

#[test]
fn failed_requests_produce_escaped_json_and_null_latency() -> TestResult {
    let mut args = parse_args(std::iter::empty())?;
    args.cold = true;
    args.label = "NaN\"\\\n\u{1}".into();
    let rt = tokio::runtime::Runtime::new()?;
    let served = fixture(range_response()?.0)?;
    let order = Arc::new(request_order(&args, 0, served.index.len())?);
    let json = run_once(&rt, &args, Proto::H1, 0, &served, &order)?;
    check_row(
        &json,
        r#"
assert row["label"] == 'NaN"\\\n\x01'
assert row["lat_ms"] == dict(p50=None, p90=None, p99=None, max=None)
assert row["tcp_scope"] == "network namespace"
assert row["window"] == 2, row
assert row["ok"] == 0 and sum(row["errors"].values()) == row["requests"] == 2
assert row["connections"] is None
if not sys.platform.startswith("linux"):
    assert row["cpu_ms"] == dict(server=None, client=None, verify=None)
"#,
    )?;
    Ok(())
}

#[test]
fn each_mode_uses_the_protocol_it_names() -> TestResult {
    let mut args = parse_args(std::iter::empty())?;
    args.window = 4;
    let (bin, index) = build_bin(args.seed, 1)?;
    let id = GrainId::of(&bin);
    let store = Arc::new(GranaryStore::new(InMemory::new()));
    tokio::runtime::Runtime::new()?.block_on(store.put_bin(id.digest(), bin))?;
    let (tls, pin) = loopback_identity()?;
    let tls = Arc::new(tls);
    let order = Arc::new(request_order(&args, 0, index.len())?);
    let index = Arc::new(index);
    for (name, version) in [
        ("h1", "HTTP/1.1"),
        ("h1-idle1", "HTTP/1.1"),
        ("h2", "HTTP/2.0"),
    ] {
        let proto = Proto::parse(name)?;
        let rt = Runtimes::new(&args)?;
        let listener = rt.server.block_on(TcpListener::bind("127.0.0.1:0"))?;
        let addr = listener.local_addr()?;
        let served = Served {
            addr,
            pin,
            url: format!("https://{addr}/bin/{}", id.digest_hex()),
            index: Arc::clone(&index),
        };
        let row = serve_and_run(rt, listener, &tls, &store, &args, proto, 0, &served, &order)?;
        check_row(
            &row,
            &format!(
                r#"
assert row["proto"] == "{name}"
assert row["requests"] == {requests} > 0
assert row["ok"] == row["requests"], row
assert row["versions"] == {{"{version}": row["requests"]}}, row
"#,
                requests = order.len(),
            ),
        )?;
    }
    Ok(())
}

#[test]
fn server_error_is_propagated() {
    assert!(finish_server(Err(std::io::Error::other("listener failed"))).is_err());
}

#[test]
fn expired_drain_exits_immediately() -> TestResult {
    if std::env::var_os("GRANARY_TEST_EXPIRED_DRAIN").is_some() {
        return finish_server(Ok(ShutdownOutcome::DeadlineExpired));
    }
    let status = std::process::Command::new(std::env::current_exe()?)
        .arg("expired_drain_exits_immediately")
        .env("GRANARY_TEST_EXPIRED_DRAIN", "1")
        .status()?;
    assert_eq!(status.code(), Some(granary_server::EXIT_DEADLINE_EXPIRED));
    Ok(())
}

fn range_response() -> TestResult<(BinIndexEntry, hyper::Response<Full<Bytes>>)> {
    let body = Bytes::from(GrainCodec::new()?.compress_grain(b"data")?);
    let len = body.len();
    let entry = BinIndexEntry {
        id: GrainId::of(b"data"),
        offset: 0,
        comp_len: len.try_into()?,
    };
    let response = hyper::Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header(CONTENT_RANGE, format!("bytes 0-{}/*", len - 1))
        .body(Full::new(body))?;
    Ok((entry, response))
}

#[tokio::test]
async fn warmup_refuses_bad_status_range_and_grain() -> TestResult {
    let (mut entry, response) = range_response()?;
    let check = |resp| std::future::ready(Ok(resp));
    warm_up(Proto::H1, &entry, check(response.clone())).await?;
    let mut bad = response.clone();
    *bad.status_mut() = StatusCode::NOT_FOUND;
    let status = warm_up(Proto::H1, &entry, check(bad)).await;
    let mut bad = response.clone();
    bad.headers_mut().remove(CONTENT_RANGE);
    let range = warm_up(Proto::H1, &entry, check(bad)).await;
    entry.id = GrainId::of(b"oops");
    let grain = warm_up(Proto::H1, &entry, check(response)).await;
    assert!(
        status.is_err() && range.is_err() && grain.is_err(),
        "{status:?} {range:?} {grain:?}"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn warmup_times_out() -> TestResult {
    let (entry, response) = range_response()?;
    let result = warm_up(Proto::H1, &entry, async {
        tokio::time::sleep(REQUEST_TIMEOUT * 2).await;
        Ok(response)
    })
    .await;
    assert!(result.is_err());
    Ok(())
}

#[tokio::test]
async fn h1_fallback_is_an_error_for_h2() -> TestResult {
    let (entry, response) = range_response()?;
    let (outcome, body) =
        checked_request(Proto::H2, &entry, std::future::ready(Ok(response))).await;
    assert!(body.is_none());
    assert_eq!(outcome.version, Some(Version::HTTP_11));
    assert!(
        outcome
            .error
            .is_some_and(|e| e.contains("protocol mismatch"))
    );
    Ok(())
}

#[test]
fn refuses_zero_port() {
    assert!(parse_args(["--port", "0"].into_iter().map(str::to_owned)).is_err());
}

#[tokio::test]
async fn range_requires_one_wildcard_length() -> TestResult {
    let (entry, response) = range_response()?;
    let last = entry.comp_len - 1;
    for suffix in ["", "42", "garbage", "* ", "*/"] {
        let mut bad = response.clone();
        bad.headers_mut()
            .insert(CONTENT_RANGE, format!("bytes 0-{last}/{suffix}").parse()?);
        assert!(
            warm_up(Proto::H1, &entry, std::future::ready(Ok(bad)))
                .await
                .is_err(),
            "{suffix:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn range_refuses_duplicate_fields() -> TestResult {
    let (entry, mut response) = range_response()?;
    let duplicate = response
        .headers()
        .get(CONTENT_RANGE)
        .ok_or("missing fixture range")?
        .clone();
    response.headers_mut().append(CONTENT_RANGE, duplicate);
    assert!(
        warm_up(Proto::H1, &entry, std::future::ready(Ok(response)))
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn range_matches_unsigned_decimal_extents() -> TestResult {
    let (entry, response) = range_response()?;
    let last = entry.comp_len - 1;
    for (first, valid) in [("00", true), ("+0", false), ("1", false), ("", false)] {
        let mut resp = response.clone();
        resp.headers_mut()
            .insert(CONTENT_RANGE, format!("bytes {first}-0{last}/*").parse()?);
        assert_eq!(
            warm_up(Proto::H1, &entry, std::future::ready(Ok(resp)))
                .await
                .is_ok(),
            valid,
            "{first}"
        );
    }
    Ok(())
}

struct ByteFrames(Arc<AtomicUsize>);

impl futures_core::Stream for ByteFrames {
    type Item = Result<hyper::body::Frame<Bytes>, std::convert::Infallible>;
    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let n = self.0.fetch_add(1, Ordering::Relaxed);
        std::task::Poll::Ready(
            (n < 100).then(|| Ok(hyper::body::Frame::data(Bytes::from_static(b"x")))),
        )
    }
}

#[tokio::test]
async fn stops_at_first_byte_over_extent() -> TestResult {
    let (entry, response) = range_response()?;
    let polls = Arc::new(AtomicUsize::new(0));
    let response =
        response.map(|_| http_body_util::StreamBody::new(ByteFrames(Arc::clone(&polls))));
    let (outcome, body) =
        checked_request(Proto::H1, &entry, std::future::ready(Ok(response))).await;
    assert!(outcome.error.is_some() && body.is_none());
    assert_eq!(polls.load(Ordering::Relaxed), entry.comp_len as usize + 1);
    Ok(())
}

#[test]
fn verifier_backlog_is_bounded_by_window() {
    let (tx, _rx) = verification_queue(1);
    let sample = || {
        (
            Outcome {
                latency_ns: 1,
                version: None,
                local_port: None,
                error: None,
            },
            Some((0, Bytes::new())),
        )
    };
    assert!(tx.try_send(sample()).is_ok());
    assert!(tx.try_send(sample()).is_err(), "queued beyond the window");
}
