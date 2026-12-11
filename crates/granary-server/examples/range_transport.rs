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
//! **The client is the production builder with one knob moved.**
//! `h2` is `HttpStore`'s own setting: ALPN `{h2, http/1.1}`, one pooled
//! connection (`pool_max_idle_per_host(1)`), the stated 2 MiB / 64 MiB
//! windows with adaptive sizing off, no Nagle, no transparent retries.
//! `h1` offers only `http/1.1` and lets the pool keep `window` idle
//! connections, which is the fair HTTP/1.1 baseline: one connection per
//! in-flight request, reused. `h1-idle1` offers only `http/1.1` with the
//! production pool size of one, which is what the shipped client would
//! do against a peer that never selects `h2`.
//!
//! **What it records per run:** the negotiated protocol of every
//! response; distinct client connections (the local port from each
//! response's `HttpInfo`) and the kernel's TCP `ActiveOpens` and
//! `RetransSegs` deltas; verified compressed and unpacked bytes;
//! per-request latency (send to last body byte); wall time; and CPU time
//! for the server, client and verifier threads, read from
//! `/proc/self/task/*/schedstat`. One JSON object per run on stdout.
//!
//! **Loss is applied OUTSIDE this process** by
//! `scripts/bench/range-transport.sh`, which owns the loopback setup and
//! the drop rule; this binary only labels the run. Linux only.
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
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use granary_core::binfmt::{self, BinIndexEntry, PackedFrame};
use granary_core::hash::GrainId;
use granary_net::accept::{AcceptConfig, serve};
use granary_net::alpn::ALPN_HTTP11;
use granary_net::pin::{PinnedServerVerifier, spki_digest};
use granary_net::tls::{ClientAuth, client_tls_config, server_tls_config};
use granary_server::GrainService;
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
use tokio::sync::watch;

/// `HttpStore`'s stream and connection windows (`http_store.rs`
/// `H2_STREAM_WINDOW` / `H2_CONN_WINDOW`), restated because they are
/// crate-private there.
const H2_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
const H2_CONN_WINDOW: u32 = 64 * 1024 * 1024;
/// `fetcher.rs` `FETCH_WINDOW`: the read path's requests in flight.
const FETCH_WINDOW: usize = 32;
/// Per-request bound, so a stalled run ends with a recorded error.
const REQUEST_TIMEOUT: Duration = Duration::from_mins(1);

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

fn parse_args() -> Result<Args, String> {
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
    let mut it = std::env::args().skip(1);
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
    if args.window == 0 || args.reps == 0 || args.passes == 0 || args.bin_mib == 0 {
        return Err("--window, --reps, --passes and --bin-mib must be positive".to_owned());
    }
    Ok(args)
}

/// splitmix64: a fixed, dependency-free stream, so a seed names the bin.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap_or(0)
    }
}

/// One bin of incompressible grains, 128-384 KiB each (mean `AVG_GRAIN`),
/// up to `bin_mib` MiB, encoded with the publisher's codec and bin format.
fn build_bin(seed: u64, bin_mib: usize) -> Result<(Vec<u8>, Vec<BinIndexEntry>), Box<dyn Error>> {
    let mut rng = Rng(seed);
    let mut codec = GrainCodec::new()?;
    let mut frames = Vec::new();
    let mut total = 0usize;
    while total < bin_mib * 1024 * 1024 {
        let len = 128 * 1024 + rng.below(256 * 1024);
        let mut grain = vec![0u8; len];
        for chunk in grain.chunks_mut(8) {
            for (dst, src) in chunk.iter_mut().zip(rng.next().to_le_bytes()) {
                *dst = src;
            }
        }
        let frame = codec.compress_grain(&grain)?;
        total += frame.len();
        frames.push(PackedFrame {
            id: GrainId::of(&grain),
            frame,
        });
    }
    let bin = binfmt::encode_bin(&frames)?;
    let index = binfmt::decode_bin(&bin)?;
    Ok((bin, index))
}

/// Summed on-CPU nanoseconds per thread-name prefix, from schedstat.
fn cpu_by_thread() -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
        return out;
    };
    for task in tasks.flatten() {
        let path = task.path();
        let comm = std::fs::read_to_string(path.join("comm")).unwrap_or_default();
        let sched = std::fs::read_to_string(path.join("schedstat")).unwrap_or_default();
        let ns: u64 = sched
            .split_whitespace()
            .next()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let group = ["gb-srv", "gb-cli", "gb-verify"]
            .into_iter()
            .find(|p| comm.trim().starts_with(p))
            .unwrap_or("other");
        *out.entry(group.to_owned()).or_insert(0) += ns;
    }
    out
}

/// The kernel's TCP counters (`ActiveOpens`, `RetransSegs`). The run is
/// the only TCP traffic in the bench container, so deltas are its own.
fn tcp_counters() -> (u64, u64) {
    let text = std::fs::read_to_string("/proc/net/snmp").unwrap_or_default();
    let mut lines = text.lines().filter(|l| l.starts_with("Tcp:"));
    let (Some(head), Some(vals)) = (lines.next(), lines.next()) else {
        return (0, 0);
    };
    let field = |name: &str| -> u64 {
        head.split_whitespace()
            .position(|h| h == name)
            .and_then(|i| vals.split_whitespace().nth(i))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    };
    (field("ActiveOpens"), field("RetransSegs"))
}

/// Nearest-rank percentile of an ascending slice, `pct` in whole percent.
fn percentile(sorted: &[f64], pct: usize) -> f64 {
    let last = sorted.len().saturating_sub(1);
    sorted
        .get((pct * last + 50) / 100)
        .copied()
        .unwrap_or(f64::NAN)
}

struct Outcome {
    latency_ms: f64,
    version: Option<Version>,
    local_port: Option<u16>,
    error: Option<String>,
}

/// The served bin, as the client sees it.
struct Served {
    addr: SocketAddr,
    pin: granary_net::pin::SpkiPin,
    url: String,
    index: Vec<BinIndexEntry>,
}

fn run_once(
    client_rt: &tokio::runtime::Runtime,
    args: &Args,
    proto: Proto,
    repetition: usize,
    served: &Served,
) -> Result<String, Box<dyn Error>> {
    let Served {
        addr,
        pin,
        ref url,
        ref index,
    } = *served;
    // A fresh pool per run: every run pays its own connection setup.
    let verifier = PinnedServerVerifier::new(vec![pin], Arc::new(granary_net::crypto_provider()))?;
    let tls = client_tls_config(Arc::new(verifier), None)?;
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_connect_timeout(Some(Duration::from_secs(10)));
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
    let idle = if proto == Proto::H1 { args.window } else { 1 };
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .retry_canceled_requests(false)
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_mins(4))
        .pool_max_idle_per_host(idle)
        .http2_initial_stream_window_size(H2_STREAM_WINDOW)
        .http2_initial_connection_window_size(H2_CONN_WINDOW)
        .http2_adaptive_window(false)
        .build(connector);

    // The same frames every pass, in a fresh seeded order per pass.
    let mut rng = Rng(args.seed ^ ((repetition as u64) << 32) ^ proto as u64);
    let mut order = Vec::with_capacity(index.len() * args.passes);
    for _ in 0..args.passes {
        let mut pass: Vec<usize> = (0..index.len()).collect();
        for i in (1..pass.len()).rev() {
            pass.swap(i, rng.below(i + 1));
        }
        order.extend(pass);
    }
    let order = Arc::new(order);
    let index: Arc<Vec<BinIndexEntry>> = Arc::new(index.clone());

    // Verification off the I/O threads, so transport CPU stays separable.
    let (tx, rx) = mpsc::channel::<(usize, Bytes)>();
    let verify_index = Arc::clone(&index);
    let verifier_thread = std::thread::Builder::new()
        .name("gb-verify".to_owned())
        .spawn(move || -> (u64, u64, u64, u64) {
            let mut codec = GrainCodec::new().ok();
            let (mut packed, mut unpacked, mut bad) = (0u64, 0u64, 0u64);
            let mut buf = Vec::new();
            for (i, body) in rx {
                let Some(entry) = verify_index.get(i) else {
                    bad += 1;
                    continue;
                };
                let ok = codec
                    .as_mut()
                    .and_then(|c| c.decompress_frame_into(&body, &mut buf).ok())
                    .filter(|grain| GrainId::of(grain) == entry.id)
                    .map(|grain| grain.len() as u64);
                match ok {
                    Some(n) => {
                        packed += body.len() as u64;
                        unpacked += n;
                    }
                    None => bad += 1,
                }
            }
            // Read here: the thread's schedstat is gone once it exits.
            let ns = std::fs::read_to_string("/proc/thread-self/schedstat")
                .ok()
                .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse().ok()))
                .unwrap_or(0);
            (packed, unpacked, bad, ns)
        })?;

    // One untimed request first, as a mount sends its root and metadata
    // reads before any bin range: the timed burst then starts from a pool
    // holding one connection, not from an empty one. (From an empty pool,
    // `window` concurrent checkouts each start a connect before ALPN has
    // said h2, so an h2 run opens `window` TCP connections and keeps one.)
    if !args.cold {
        let entry = index.first().ok_or("the bin has no frames")?;
        let req = Request::builder()
            .method(Method::GET)
            .uri(url)
            .header(
                RANGE,
                format!(
                    "bytes={}-{}",
                    entry.offset,
                    entry.offset + u64::from(entry.comp_len) - 1
                ),
            )
            .body(Full::new(Bytes::new()))?;
        client_rt
            .block_on(async {
                let resp = client.request(req).await?;
                resp.into_body().collect().await?;
                Ok::<_, Box<dyn Error + Send + Sync>>(())
            })
            .map_err(|e| e.to_string())?;
    }

    let outcomes = Arc::new(Mutex::new(Vec::with_capacity(order.len())));
    let next = Arc::new(AtomicUsize::new(0));
    let cpu0 = cpu_by_thread();
    let (opens0, retrans0) = tcp_counters();
    let started = Instant::now();
    client_rt.block_on(async {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..args.window {
            let (client, order, index, next, outcomes, tx, url) = (
                client.clone(),
                Arc::clone(&order),
                Arc::clone(&index),
                Arc::clone(&next),
                Arc::clone(&outcomes),
                tx.clone(),
                url.to_owned(),
            );
            tasks.spawn(async move {
                loop {
                    let k = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&i) = order.get(k) else { break };
                    let Some(entry) = index.get(i) else { break };
                    let first = entry.offset;
                    let last = entry.offset + u64::from(entry.comp_len) - 1;
                    let t = Instant::now();
                    let result = tokio::time::timeout(REQUEST_TIMEOUT, async {
                        let req = Request::builder()
                            .method(Method::GET)
                            .uri(url.as_str())
                            .header(RANGE, format!("bytes={first}-{last}"))
                            .body(Full::new(Bytes::new()))
                            .map_err(|e| e.to_string())?;
                        let resp = client.request(req).await.map_err(|e| format!("{e:?}"))?;
                        let version = resp.version();
                        let port = resp
                            .extensions()
                            .get::<HttpInfo>()
                            .map(|h| h.local_addr().port());
                        if resp.status() != StatusCode::PARTIAL_CONTENT {
                            return Err(format!("status {}", resp.status()));
                        }
                        let want = format!("bytes {first}-{last}/");
                        let range_ok = resp
                            .headers()
                            .get(CONTENT_RANGE)
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|v| v.starts_with(&want));
                        if !range_ok {
                            return Err("content-range mismatch".to_owned());
                        }
                        let body = resp
                            .into_body()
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
                        Ok((version, port, body))
                    })
                    .await;
                    let latency_ms = t.elapsed().as_secs_f64() * 1e3;
                    let outcome = match result {
                        Ok(Ok((version, local_port, body))) => {
                            let _sent = tx.send((i, body));
                            Outcome {
                                latency_ms,
                                version: Some(version),
                                local_port,
                                error: None,
                            }
                        }
                        Ok(Err(e)) => Outcome {
                            latency_ms,
                            version: None,
                            local_port: None,
                            error: Some(e),
                        },
                        Err(_) => Outcome {
                            latency_ms,
                            version: None,
                            local_port: None,
                            error: Some("request timeout".to_owned()),
                        },
                    };
                    if let Ok(mut all) = outcomes.lock() {
                        all.push(outcome);
                    }
                }
            });
        }
        while tasks.join_next().await.is_some() {}
    });
    let wall = started.elapsed();
    let (opens1, retrans1) = tcp_counters();
    drop(tx);
    drop(client);
    let (packed, unpacked, bad, verify_ns) =
        verifier_thread.join().map_err(|_| "verifier panicked")?;
    let cpu1 = cpu_by_thread();
    let cpu_ms = |g: &str| {
        (cpu1
            .get(g)
            .copied()
            .unwrap_or(0)
            .saturating_sub(cpu0.get(g).copied().unwrap_or(0))) as f64
            / 1e6
    };

    let outcomes = Arc::try_unwrap(outcomes)
        .map_err(|_| "outcomes still shared")?
        .into_inner()
        .map_err(|_| "outcomes poisoned")?;
    let mut lat: Vec<f64> = outcomes
        .iter()
        .filter(|o| o.error.is_none())
        .map(|o| o.latency_ms)
        .collect();
    lat.sort_by(f64::total_cmp);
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
    let mut json = String::new();
    let _ = write!(
        json,
        "{{\"label\":\"{}\",\"proto\":\"{}\",\"rep\":{repetition},\"cold\":{},\"window\":{},\"requests\":{},\"ok\":{},\
         \"versions\":{{{}}},\"errors\":{{{}}},\"connections\":{},\"tcp_active_opens\":{},\"tcp_retrans_segs\":{},\
         \"verified_packed_bytes\":{packed},\"verified_unpacked_bytes\":{unpacked},\"verify_failures\":{bad},\
         \"wall_s\":{secs:.3},\"goodput_mib_s\":{:.1},\"lat_ms\":{{\"p50\":{:.2},\"p90\":{:.2},\"p99\":{:.2},\"max\":{:.2}}},\
         \"cpu_ms\":{{\"server\":{:.0},\"client\":{:.0},\"verify\":{:.0}}},\"server\":\"{addr}\"}}",
        args.label,
        proto.name(),
        args.cold,
        args.window,
        order.len(),
        lat.len(),
        versions
            .iter()
            .map(|(k, v)| format!("\"{k}\":{v}"))
            .collect::<Vec<_>>()
            .join(","),
        errors
            .iter()
            .map(|(k, v)| format!("\"{}\":{v}", k.replace(['"', '\\'], "'")))
            .collect::<Vec<_>>()
            .join(","),
        ports.len(),
        opens1.saturating_sub(opens0),
        retrans1.saturating_sub(retrans0),
        packed as f64 / 1_048_576.0 / secs,
        percentile(&lat, 50),
        percentile(&lat, 90),
        percentile(&lat, 99),
        lat.last().copied().unwrap_or(f64::NAN),
        cpu_ms("gb-srv"),
        cpu_ms("gb-cli"),
        verify_ns as f64 / 1e6,
    );
    Ok(json)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = parse_args().map_err(|e| {
        eprintln!("range_transport: {e}");
        e
    })?;
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.server_workers)
        .thread_name("gb-srv")
        .enable_all()
        .build()?;
    let client_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.client_workers)
        .thread_name("gb-cli")
        .enable_all()
        .build()?;

    let (bin, index) = build_bin(args.seed, args.bin_mib)?;
    let digest = *GrainId::of(&bin).digest();
    eprintln!(
        "range_transport: bin {} frames, {} bytes, digest {}",
        index.len(),
        bin.len(),
        GrainId::of(&bin).digest_hex()
    );
    let store = Arc::new(GranaryStore::new(InMemory::new()));
    server_rt.block_on(store.put_bin(&digest, bin))?;

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, args.port));
    let identity = rcgen::generate_simple_self_signed(vec![Ipv4Addr::LOCALHOST.to_string()])?;
    let cert = identity.cert.der().clone();
    let pin = spki_digest(&cert)?;
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let tls = Arc::new(server_tls_config(vec![cert], key.into(), ClientAuth::None)?);
    let service = GrainService::new(store, "", args.server_workers).with_read_only();
    let listener = server_rt.block_on(TcpListener::bind(addr))?;
    let (shutdown, rx) = watch::channel(false);
    let accept_loop = server_rt.spawn(serve(listener, tls, service, rx, AcceptConfig::default()));

    let mut url = format!("https://{addr}/bin/");
    for b in digest {
        let _ = write!(url, "{b:02x}");
    }
    let served = Served {
        addr,
        pin,
        url,
        index,
    };
    for repetition in 0..args.reps {
        for &proto in &args.protos {
            let line = run_once(&client_rt, &args, proto, repetition, &served)?;
            println!("{line}");
        }
    }
    let _ = shutdown.send(true);
    let _ = server_rt.block_on(accept_loop);
    Ok(())
}
