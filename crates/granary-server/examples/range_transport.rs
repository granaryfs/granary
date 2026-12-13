// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! HTTP/1.1 versus pooled HTTP/2 bin range reads over the shipped server
//! stack (#157).
//!
//! **What this measures.** One process serves one bin of random grains
//! from an in-memory [`GranaryStore`] through the SHIPPED read path —
//! `server_tls_config`, `granary_net::accept::serve` with
//! `AcceptConfig::default()`, and `GrainService::new(..).with_read_only()`
//! — and a client reads every frame of that bin back as one `GET
//! /bin/{digest}` with a `Range`, `window` requests in flight at a time,
//! exactly the request shape `HttpStore::get_bin_range` sends. Every body
//! is decompressed and hashed back to its grain id before it is counted
//! as verified.
//!
//! **Client settings vary the ALPN offer and idle pool limit.**
//! `h2` is `HttpStore`'s own setting: ALPN `{h2, http/1.1}`, one idle
//! connection allowed (`pool_max_idle_per_host(1)`), the stated 2 MiB / 64 MiB
//! windows with adaptive sizing off, no Nagle, no transparent retries.
//! `h1` offers only `http/1.1` and lets the pool keep `window` idle
//! connections, which is the fair HTTP/1.1 baseline: one connection per
//! in-flight request, reused. `h1-idle1` offers only `http/1.1` with the
//! production pool size of one, which is what the shipped client would
//! do against a peer that never selects `h2`.
//!
//! **What it records per run:** the negotiated protocol of every
//! response; distinct client connections (the local port from each
//! response's `HttpInfo`) and network namespace TCP `ActiveOpens` and
//! `RetransSegs` deltas (including unrelated traffic); verified compressed and unpacked bytes;
//! per-request latency (send to last body byte); wall time; and CPU time
//! for the server, client and verifier threads, read from
//! `/proc/self/task/*/schedstat`. Unavailable counters are null.
//! Wall time ends when the request workers finish, including any
//! backpressure from the verifier queue. The reported window caps both
//! workers and queued responses at the number of requests. TCP snapshots
//! bracket wall time and CPU snapshots bracket both TCP reads. The verifier
//! can keep draining during the end snapshots. We wait for it to finish
//! and tear down the pool after sampling.
//! Only verified requests contribute latency. Verification failures are
//! separate from transport errors. One JSON object per run on stdout.
//!
//! Network shaping is out of scope. The operator applies any shaping
//! outside the tool and describes the condition with `--label`.
//! CPU and TCP counters require Linux.
//!
//! **HTTP/3 is deliberately absent.** #157 benchmarks an HTTP/3 candidate
//! as its own run against the same workload; this harness is the TCP
//! baseline that run is compared with.
//!
//! ```text
//! cargo run --release -p granary-server --example range_transport -- \
//!     --label clean --port 18443 --protos h1,h1-idle1,h2 --reps 5
//! ```

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::cast_precision_loss,
    clippy::too_many_lines,
    reason = "a benchmark that prints its results, reports byte counts as floats \
              and keeps one run's measurement in one function"
)]
#![expect(
    clippy::disallowed_methods,
    reason = "a wall-clock benchmark: `Instant::now` IS the measurement and \
              `JoinSet::spawn` is the request window; nothing here runs under the sim"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use granary_core::binfmt::{self, BinIndexEntry, PackedFrame};
use granary_core::hash::GrainId;
use granary_core::rng::{Rng, SeededRng};
use granary_net::accept::{AcceptConfig, ShutdownOutcome, serve};
use granary_net::alpn::ALPN_HTTP11;
use granary_net::pin::{PinnedServerVerifier, spki_digest};
use granary_net::tls::{ClientAuth, client_tls_config, server_tls_config};
use granary_server::{GrainService, json_string, quantile};
use granary_store::backend::GranaryStore;
use granary_store::codec::GrainCodec;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::header::{CONTENT_RANGE, RANGE};
use hyper::{Method, Request, StatusCode, Version};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::{HttpConnector, HttpInfo};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use object_store::memory::InMemory;
use rustls_pki_types::PrivatePkcs8KeyDer;
use tokio::net::TcpListener;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{mpsc, watch};

/// `HttpStore`'s stream and connection windows (`http_store.rs`
/// `H2_STREAM_WINDOW` / `H2_CONN_WINDOW`), restated because they are
/// crate-private there.
const H2_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
const H2_CONN_WINDOW: u32 = 64 * 1024 * 1024;
/// `fetcher.rs` `FETCH_WINDOW`: the read path's requests in flight.
const FETCH_WINDOW: usize = 32;
/// Per-request bound, so a stalled run ends with a recorded error.
const REQUEST_TIMEOUT: Duration = Duration::from_mins(1);
const MIB: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proto {
    H1,
    H1Idle1,
    H2,
}

impl Proto {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "h1" => Ok(Self::H1),
            "h1-idle1" => Ok(Self::H1Idle1),
            "h2" => Ok(Self::H2),
            other => Err(format!("unknown protocol {other:?} (h1, h1-idle1, h2)")),
        }
    }
    const fn name(self) -> &'static str {
        match self {
            Self::H1 => "h1",
            Self::H1Idle1 => "h1-idle1",
            Self::H2 => "h2",
        }
    }
}

#[derive(Debug)]
struct Args {
    label: String,
    port: u16,
    protos: Vec<Proto>,
    reps: usize,
    passes: usize,
    window: usize,
    bin_mib: usize,
    seed: u64,
    server_workers: usize,
    client_workers: usize,
    /// Start the timed burst from an empty pool (no untimed first request).
    cold: bool,
}

impl Args {
    fn window_for(&self, requests: usize) -> usize {
        self.window.min(requests)
    }
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut args = Args {
        label: "unlabelled".to_owned(),
        port: 18443,
        protos: vec![Proto::H1, Proto::H1Idle1, Proto::H2],
        reps: 3,
        passes: 2,
        window: FETCH_WINDOW,
        bin_mib: 64,
        seed: 157,
        server_workers: 2,
        client_workers: 2,
        cold: false,
    };
    while let Some(flag) = it.next() {
        if flag == "--cold" {
            args.cold = true;
            continue;
        }
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let num = |v: &str| v.parse::<usize>().map_err(|e| format!("{flag}: {e}"));
        match flag.as_str() {
            "--label" => args.label = value,
            "--port" => args.port = value.parse().map_err(|e| format!("--port: {e}"))?,
            "--protos" => {
                args.protos = value
                    .split(',')
                    .map(Proto::parse)
                    .collect::<Result<_, _>>()?;
            }
            "--reps" => args.reps = num(&value)?,
            "--passes" => args.passes = num(&value)?,
            "--window" => args.window = num(&value)?,
            "--bin-mib" => args.bin_mib = num(&value)?,
            "--seed" => args.seed = value.parse().map_err(|e| format!("--seed: {e}"))?,
            "--server-workers" => args.server_workers = num(&value)?,
            "--client-workers" => args.client_workers = num(&value)?,
            other => return Err(format!("unknown flag {other}")),
        }
    }
    if args.port == 0 {
        return Err("--port must be positive".to_owned());
    }
    if args.window == 0 || args.reps == 0 || args.passes == 0 || args.bin_mib == 0 {
        return Err("--window, --reps, --passes and --bin-mib must be positive".to_owned());
    }
    if args.window > tokio::sync::Semaphore::MAX_PERMITS {
        return Err("--window exceeds the verifier channel capacity".to_owned());
    }
    if args.client_workers == 0 || args.server_workers == 0 {
        return Err("--client-workers and --server-workers must be positive".to_owned());
    }
    let max_mib = binfmt::BIN_MAX_BYTES / MIB as u64;
    if args.bin_mib as u64 > max_mib {
        return Err(format!("--bin-mib exceeds the bin limit of {max_mib} MiB"));
    }
    Ok(args)
}

/// One bin of incompressible grains, 128-384 KiB each (mean `AVG_GRAIN`),
/// up to `bin_mib` MiB, encoded with the publisher's codec and bin format.
fn build_bin(seed: u64, bin_mib: usize) -> Result<(Vec<u8>, Vec<BinIndexEntry>), Box<dyn Error>> {
    let mut rng = SeededRng::new(seed);
    let mut codec = GrainCodec::new()?;
    let mut frames = Vec::new();
    let mut total = binfmt::BIN_FIXED_HEADER_LEN;
    loop {
        let len = 128 * 1024 + usize::try_from(rng.below(256 * 1024))?;
        let mut grain = vec![0u8; len];
        for chunk in grain.chunks_mut(8) {
            for (dst, src) in chunk.iter_mut().zip(rng.next_u64().to_le_bytes()) {
                *dst = src;
            }
        }
        let frame = codec.compress_grain(&grain)?;
        total += binfmt::BIN_INDEX_ENTRY_LEN + frame.len();
        if total > bin_mib * MIB {
            break;
        }
        frames.push(PackedFrame {
            id: GrainId::of(&grain),
            frame,
        });
    }
    let bin = binfmt::encode_bin(&frames)?;
    let index = binfmt::decode_bin(&bin)?;
    Ok((bin, index))
}

fn schedstat_ns(path: &std::path::Path) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// A partial sum would present missing workers as idle.
fn cpu_by_thread() -> Option<BTreeMap<&'static str, u64>> {
    let mut out = BTreeMap::new();
    for task in std::fs::read_dir("/proc/self/task").ok()? {
        let path = task.ok()?.path();
        let comm = std::fs::read_to_string(path.join("comm")).ok()?;
        if let Some(group) = ["gb-srv", "gb-cli", "gb-verify"]
            .into_iter()
            .find(|p| comm.trim().starts_with(p))
        {
            *out.entry(group).or_insert(0) += schedstat_ns(&path.join("schedstat"))?;
        }
    }
    Some(out)
}

/// Linux SNMP counters include all TCP traffic in the network namespace.
fn tcp_counters() -> (Option<u64>, Option<u64>) {
    parse_tcp(&std::fs::read_to_string("/proc/net/snmp").unwrap_or_default())
}

fn parse_tcp(text: &str) -> (Option<u64>, Option<u64>) {
    let mut lines = text.lines().filter(|l| l.starts_with("Tcp:"));
    let (Some(head), Some(vals)) = (lines.next(), lines.next()) else {
        return (None, None);
    };
    let field = |name: &str| {
        let i = head.split_whitespace().position(|h| h == name)?;
        vals.split_whitespace().nth(i)?.parse().ok()
    };
    (field("ActiveOpens"), field("RetransSegs"))
}

fn delta(before: Option<u64>, after: Option<u64>) -> Option<u64> {
    after?.checked_sub(before?)
}

fn json_number(value: Option<impl std::fmt::Display>) -> String {
    value.map_or_else(|| "null".to_owned(), |n| n.to_string())
}

fn latency_ms(samples: &[u128], percent: usize) -> String {
    json_number(
        quantile(samples, percent)
            .ok()
            .map(|ns| format!("{:.2}", ns as f64 / 1e6)),
    )
}

struct Outcome {
    latency_ns: u128,
    version: Option<Version>,
    local_port: Option<u16>,
    error: Option<String>,
}

/// The served bin, as the client sees it.
struct Served {
    addr: SocketAddr,
    pin: granary_net::pin::SpkiPin,
    url: String,
    index: Arc<Vec<BinIndexEntry>>,
}

fn request_order(
    args: &Args,
    repetition: usize,
    frames: usize,
) -> Result<Vec<usize>, Box<dyn Error>> {
    let mut rng = SeededRng::new(args.seed ^ ((repetition as u64) << 32));
    let mut order = Vec::new();
    order.try_reserve_exact(frames.checked_mul(args.passes).ok_or("too many requests")?)?;
    for _ in 0..args.passes {
        let mut pass: Vec<usize> = (0..frames).collect();
        for i in (1..pass.len()).rev() {
            pass.swap(i, usize::try_from(rng.below(i as u64 + 1))?);
        }
        order.extend(pass);
    }
    Ok(order)
}

async fn join_workers(mut tasks: tokio::task::JoinSet<()>) -> Result<(), tokio::task::JoinError> {
    while let Some(result) = tasks.join_next().await {
        result?;
    }
    Ok(())
}

async fn send_range(
    client: &Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    url: &str,
    entry: &BinIndexEntry,
) -> Result<hyper::Response<hyper::body::Incoming>, String> {
    let first = entry.offset;
    let last = first + u64::from(entry.comp_len) - 1;
    let req = Request::builder()
        .method(Method::GET)
        .uri(url)
        .header(RANGE, format!("bytes={first}-{last}"))
        .body(Full::new(Bytes::new()))
        .map_err(|e| e.to_string())?;
    client.request(req).await.map_err(|e| format!("{e:?}"))
}

async fn warm_up<B>(
    proto: Proto,
    entry: &BinIndexEntry,
    response: impl Future<Output = Result<hyper::Response<B>, String>>,
) -> Result<(), String>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn Error + Send + Sync>>,
{
    let (outcome, body) = checked_request(proto, entry, response).await;
    let body = body.ok_or_else(|| outcome.error.unwrap_or_else(|| "missing body".to_owned()))?;
    let mut codec = GrainCodec::new().map_err(|e| e.to_string())?;
    verified_len(&mut codec, &mut Vec::new(), entry, &body).ok_or("grain verification failed")?;
    Ok(())
}

fn verified_len(
    codec: &mut GrainCodec,
    buf: &mut Vec<u8>,
    entry: &BinIndexEntry,
    body: &[u8],
) -> Option<u64> {
    let grain = codec.decompress_frame_into(body, buf).ok()?;
    (GrainId::of(grain) == entry.id).then_some(grain.len() as u64)
}

// HttpStore's private content_range_of and parse_content_range accept
// unsigned decimal offsets (including leading zeroes) and no object length.
fn content_range(headers: &hyper::HeaderMap) -> Option<(u64, u64)> {
    let mut fields = headers.get_all(CONTENT_RANGE).iter();
    let (Some(field), None) = (fields.next(), fields.next()) else {
        return None;
    };
    let (first, last) = field
        .to_str()
        .ok()?
        .strip_prefix("bytes ")?
        .strip_suffix("/*")?
        .split_once('-')?;
    let decimal = |s: &str| {
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u64>().ok()
    };
    let (first, last) = (decimal(first)?, decimal(last)?);
    (first <= last).then_some((first, last))
}

async fn checked_request<B>(
    proto: Proto,
    entry: &BinIndexEntry,
    response: impl Future<Output = Result<hyper::Response<B>, String>>,
) -> (Outcome, Option<Bytes>)
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn Error + Send + Sync>>,
{
    let first = entry.offset;
    let last = first + u64::from(entry.comp_len) - 1;
    let mut version = None;
    let mut local_port = None;
    let t = Instant::now();
    let result = tokio::time::timeout(REQUEST_TIMEOUT, async {
        let resp = response.await?;
        version = Some(resp.version());
        local_port = resp
            .extensions()
            .get::<HttpInfo>()
            .map(|h| h.local_addr().port());
        let expected = match proto {
            Proto::H1 | Proto::H1Idle1 => Version::HTTP_11,
            Proto::H2 => Version::HTTP_2,
        };
        if resp.version() != expected {
            return Err(format!(
                "protocol mismatch: expected {expected:?}, got {:?}",
                resp.version()
            ));
        }
        if resp.status() != StatusCode::PARTIAL_CONTENT {
            return Err(format!("status {}", resp.status()));
        }
        if content_range(resp.headers()) != Some((first, last)) {
            return Err("content-range mismatch".to_owned());
        }
        let body = http_body_util::Limited::new(resp.into_body(), entry.comp_len as usize)
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        if body.len() != entry.comp_len as usize {
            return Err(format!(
                "body {} under extent {}",
                body.len(),
                entry.comp_len
            ));
        }
        Ok(body)
    })
    .await
    .unwrap_or_else(|_| Err("request timeout".to_owned()));
    let (body, error) = match result {
        Ok(body) => (Some(body), None),
        Err(e) => (None, Some(e)),
    };
    (
        Outcome {
            latency_ns: t.elapsed().as_nanos(),
            version,
            local_port,
            error,
        },
        body,
    )
}

fn run_once(
    client_rt: &Runtime,
    args: &Args,
    proto: Proto,
    repetition: usize,
    served: &Served,
    order: &Arc<Vec<usize>>,
) -> Result<String, Box<dyn Error>> {
    let Served {
        addr: _,
        pin,
        ref url,
        ref index,
    } = *served;
    let window = args.window_for(order.len());
    // Each run warms its own pool unless --cold is set.
    let verifier = PinnedServerVerifier::new(vec![pin], Arc::new(granary_net::crypto_provider()))?;
    let tls = client_tls_config(Arc::new(verifier), None)?;
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_connect_timeout(Some(granary_client::CONNECT_TIMEOUT));
    http.set_nodelay(true);
    http.set_keepalive(Some(Duration::from_mins(1)));
    let connector = match proto {
        // NOT `HttpsConnectorBuilder::enable_http1()` alone: hyper-rustls
        // leaves the ALPN list EMPTY for an h1-only connector, and the
        // server refuses a handshake that offers no ALPN (`alpn.rs`), so
        // every h1 request would fail. The tuple form takes the config
        // as given, here with an explicit `{http/1.1}` offer. Every
        // target below is `https://`, so `https_only` loses nothing.
        Proto::H1 | Proto::H1Idle1 => {
            let mut tls = tls;
            tls.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
            HttpsConnector::from((http, tls))
        }
        // The shipped offer, `{h2, http/1.1}`; the server selects h2.
        Proto::H2 => HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http),
    };
    let idle = if proto == Proto::H1 { window } else { 1 };
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .retry_canceled_requests(false)
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_mins(4))
        .pool_max_idle_per_host(idle)
        .http2_initial_stream_window_size(H2_STREAM_WINDOW)
        .http2_initial_connection_window_size(H2_CONN_WINDOW)
        .http2_adaptive_window(false)
        .build(connector);

    // A mount reads metadata before bin ranges. Warm the pool similarly
    // unless measuring cold checkouts, which can race to open multiple
    // TCP connections before ALPN selects h2.
    if !args.cold {
        let entry = index.first().ok_or("the bin has no frames")?;
        client_rt
            .block_on(warm_up(proto, entry, send_range(&client, url, entry)))
            .map_err(|e| format!("warm-up: {e}"))?;
    }

    measure_run(
        client_rt,
        args,
        proto,
        repetition,
        served,
        order.len(),
        |tasks, tx| {
            let next = Arc::new(AtomicUsize::new(0));
            for _ in 0..window {
                let (client, order, index, next, tx, url) = (
                    client.clone(),
                    Arc::clone(order),
                    Arc::clone(index),
                    Arc::clone(&next),
                    tx.clone(),
                    url.to_owned(),
                );
                tasks.spawn(async move {
                    loop {
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&i) = order.get(k) else { break };
                        let Some(entry) = index.get(i) else { break };
                        let (outcome, body) =
                            checked_request(proto, entry, send_range(&client, &url, entry)).await;
                        if tx.send((outcome, body.map(|b| (i, b)))).await.is_err() {
                            break;
                        }
                    }
                });
            }
        },
    )
}

type Sample = (Outcome, Option<(usize, Bytes)>);

fn verification_queue(window: usize) -> (mpsc::Sender<Sample>, mpsc::Receiver<Sample>) {
    mpsc::channel(window)
}

fn measure_run(
    client_rt: &Runtime,
    args: &Args,
    proto: Proto,
    repetition: usize,
    served: &Served,
    requests: usize,
    spawn: impl FnOnce(&mut tokio::task::JoinSet<()>, &mpsc::Sender<Sample>),
) -> Result<String, Box<dyn Error>> {
    let addr = served.addr;
    // Verification off the I/O threads, so transport CPU stays separable.
    let window = args.window_for(requests);
    if window == 0 {
        return Err("empty request window".into());
    }
    let (tx, mut rx) = verification_queue(window);
    let (ready, started_verifier) = std::sync::mpsc::sync_channel(0);
    let verify_index = Arc::clone(&served.index);
    let verifier_thread = std::thread::Builder::new()
        .name("gb-verify".to_owned())
        .spawn(move || {
            let mut codec = GrainCodec::new().ok();
            let (mut packed, mut unpacked, mut bad) = (0u64, 0u64, 0u64);
            let mut buf = Vec::new();
            let mut outcomes = Vec::with_capacity(requests);
            let mut lat = Vec::with_capacity(requests);
            let _ = ready.send(());
            while let Some((outcome, frame)) = rx.blocking_recv() {
                let latency = outcome.latency_ns;
                outcomes.push(outcome);
                let Some((i, body)) = frame else { continue };
                let ok = verify_index
                    .get(i)
                    .and_then(|entry| verified_len(codec.as_mut()?, &mut buf, entry, &body));
                match ok {
                    Some(n) => {
                        packed += body.len() as u64;
                        unpacked += n;
                        lat.push(latency);
                    }
                    None => bad += 1,
                }
            }
            (packed, unpacked, bad, outcomes, lat)
        })?;

    // The verifier must be visible in /proc at both sampling boundaries.
    started_verifier.recv()?;
    let cpu0 = cpu_by_thread();
    let (opens0, retrans0) = tcp_counters();
    let started = Instant::now();
    let workers = client_rt.block_on(async {
        let mut tasks = tokio::task::JoinSet::new();
        spawn(&mut tasks, &tx);
        let count = tasks.len();
        join_workers(tasks).await.map(|()| count)
    });
    let wall = started.elapsed();
    let (opens1, retrans1) = tcp_counters();
    let cpu1 = cpu_by_thread();
    drop(tx);
    let (packed, unpacked, bad, outcomes, lat) =
        verifier_thread.join().map_err(|_| "verifier panicked")?;
    let worker_count = workers?;
    let cpu_ns = |g: &str| {
        delta(
            cpu0.as_ref()?.get(g).copied(),
            cpu1.as_ref()?.get(g).copied(),
        )
    };
    let millis = |ns: Option<u64>| json_number(ns.map(|n| format!("{:.0}", n as f64 / 1e6)));

    if outcomes.len() != requests {
        return Err("incomplete request window".into());
    }
    let mut versions: BTreeMap<String, usize> = BTreeMap::new();
    let mut errors: BTreeMap<String, usize> = BTreeMap::new();
    let mut ports = BTreeSet::new();
    for o in &outcomes {
        if let Some(v) = o.version {
            *versions.entry(format!("{v:?}")).or_insert(0) += 1;
        }
        if let Some(p) = o.local_port {
            ports.insert(p);
        }
        if let Some(e) = &o.error {
            *errors.entry(e.clone()).or_insert(0) += 1;
        }
    }
    let secs = wall.as_secs_f64();
    let counts = |map: &BTreeMap<String, usize>| {
        map.iter()
            .map(|(k, v)| format!("{}:{v}", json_string(k)))
            .collect::<Vec<_>>()
            .join(",")
    };
    let goodput = (secs > 0.0).then(|| format!("{:.1}", packed as f64 / MIB as f64 / secs));
    Ok(format!(
        "{{\"label\":{},\"proto\":\"{}\",\"rep\":{repetition},\"cold\":{},\"window\":{},\"requests\":{},\"ok\":{},\
         \"versions\":{{{}}},\"errors\":{{{}}},\"connections\":{},\"tcp_scope\":\"network namespace\",\
         \"tcp_active_opens\":{},\"tcp_retrans_segs\":{},\
         \"verified_packed_bytes\":{packed},\"verified_unpacked_bytes\":{unpacked},\"verify_failures\":{bad},\
         \"wall_s\":{secs:.3},\"goodput_mib_s\":{},\"lat_ms\":{{\"p50\":{},\"p90\":{},\"p99\":{},\"max\":{}}},\
         \"cpu_ms\":{{\"server\":{},\"client\":{},\"verify\":{}}},\"server\":\"{addr}\"}}",
        json_string(&args.label),
        proto.name(),
        args.cold,
        worker_count,
        requests,
        lat.len(),
        counts(&versions),
        counts(&errors),
        ports.len(),
        json_number(delta(opens0, opens1)),
        json_number(delta(retrans0, retrans1)),
        json_number(goodput),
        latency_ms(&lat, 50),
        latency_ms(&lat, 90),
        latency_ms(&lat, 99),
        latency_ms(&lat, 100),
        millis(cpu_ns("gb-srv")),
        millis(cpu_ns("gb-cli")),
        millis(cpu_ns("gb-verify")),
    ))
}

struct Runtimes {
    server: Runtime,
    client: Runtime,
}

impl Runtimes {
    fn new(args: &Args) -> Result<Self, std::io::Error> {
        let build = |workers, name: &'static str| {
            Builder::new_multi_thread()
                .worker_threads(workers)
                .thread_name(name)
                .enable_all()
                .build()
        };
        Ok(Self {
            server: build(args.server_workers, "gb-srv")?,
            client: build(args.client_workers, "gb-cli")?,
        })
    }
}

fn for_each_run(
    args: &Args,
    frames: usize,
    mut run: impl FnMut(Runtimes, Proto, usize, &Arc<Vec<usize>>) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    for repetition in 0..args.reps {
        let order = Arc::new(request_order(args, repetition, frames)?);
        for &proto in &args.protos {
            run(Runtimes::new(args)?, proto, repetition, &order)?;
        }
    }
    Ok(())
}

fn finish_server(result: std::io::Result<ShutdownOutcome>) -> Result<(), Box<dyn Error>> {
    match result? {
        ShutdownOutcome::Drained => Ok(()),
        ShutdownOutcome::DeadlineExpired => {
            std::process::exit(granary_server::EXIT_DEADLINE_EXPIRED)
        }
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = parse_args(std::env::args().skip(1)).map_err(|e| {
        eprintln!("range_transport: {e}");
        e
    })?;

    let (bin, index) = build_bin(args.seed, args.bin_mib)?;
    let id = GrainId::of(&bin);
    let digest = id.digest_hex();
    eprintln!(
        "range_transport: bin {} frames, {} bytes, digest {}",
        index.len(),
        bin.len(),
        digest
    );
    let store = Arc::new(GranaryStore::new(InMemory::new()));
    Builder::new_current_thread()
        .build()?
        .block_on(store.put_bin(id.digest(), bin))?;

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, args.port));
    let identity = rcgen::generate_simple_self_signed(vec![Ipv4Addr::LOCALHOST.to_string()])?;
    let cert = identity.cert.der().clone();
    let pin = spki_digest(&cert)?;
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let tls = Arc::new(server_tls_config(vec![cert], key.into(), ClientAuth::None)?);
    let url = format!("https://{addr}/bin/{digest}");
    let served = Served {
        addr,
        pin,
        url,
        index: Arc::new(index),
    };
    for_each_run(&args, served.index.len(), |rt, proto, repetition, order| {
        let listener = rt.server.block_on(TcpListener::bind(addr))?;
        let service =
            GrainService::new(Arc::clone(&store), "", args.server_workers).with_read_only();
        let (shutdown, rx) = watch::channel(false);
        let accept_loop = rt.server.spawn(serve(
            listener,
            Arc::clone(&tls),
            service,
            rx,
            AcceptConfig::default(),
        ));

        let result = run_once(&rt.client, &args, proto, repetition, &served, order);
        // When a pooled checkout wins, hyper-util can finish a competing
        // connect on the executor. Stop those tasks before draining the server.
        drop(rt.client);
        let _ = shutdown.send(true);
        finish_server(rt.server.block_on(accept_loop)?)?;
        println!("{}", result?);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    mod range_transport;
}
