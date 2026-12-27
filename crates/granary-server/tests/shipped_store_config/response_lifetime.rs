// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The shipped binary gives the memory of an HTTP/2 answer back when a slow
//! client reads it to the end, resets its stream or drops its connection.
//!
//! Each client limits its stream window, so the server must keep the body. A
//! small body would otherwise disappear into the TLS and kernel buffers.

use std::task::Poll;

use granary_net::alpn::ALPN_H2;
use granary_store::backend::GranaryStore;
use tokio::task::{JoinError, JoinHandle};

use super::*;

/// How a client ends a read that it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// It reads slowly, but to the last byte.
    Read,
    /// It resets the stream and keeps the connection.
    Reset,
    /// It drops the connection without a reset.
    Disconnect,
}

/// The task that runs a client connection. It stops when this value is dropped.
struct ClientConnection(JoinHandle<()>);

impl ClientConnection {
    #[expect(
        clippy::disallowed_methods,
        reason = "the connection runs while the test waits for the server"
    )]
    fn spawn(connection: impl Future<Output = Result<(), h2::Error>> + Send + 'static) -> Self {
        Self(tokio::spawn(async move {
            let _ended = connection.await;
        }))
    }

    fn is_open(&self) -> bool {
        !self.0.is_finished()
    }

    /// Closes the connection and waits until it is closed. The error is
    /// `is_cancelled` unless the connection had already ended by itself.
    async fn close(&mut self) -> Result<(), JoinError> {
        self.0.abort();
        (&mut self.0).await
    }
}

impl Drop for ClientConnection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// An answered range read that the client has not read to the end.
struct HeldRead {
    body: h2::RecvStream,
    send: h2::SendStream<Bytes>,
    /// Keeps the connection open when no stream is left.
    _client: h2::client::SendRequest<Bytes>,
    connection: ClientConnection,
}

impl HeldRead {
    /// Asks for `range` of `path` on a new connection. The server may send
    /// `window` bytes of the body before the client reads. An answer other
    /// than `206` is returned as its status.
    async fn open(
        addr: SocketAddr,
        trust: &Path,
        path: &str,
        range: &str,
        window: u32,
    ) -> Result<Result<Self, StatusCode>, Box<dyn std::error::Error>> {
        let (mut client, connection) = tokio::time::timeout(READY_BOUND, async {
            let stream = tls::connect(addr, &tls_connector(trust, ALPN_H2)).await?;
            let (client, connection) = h2::client::Builder::new()
                .initial_window_size(window)
                .handshake(stream)
                .await?;
            let connection = ClientConnection::spawn(connection);
            Ok::<_, Box<dyn std::error::Error>>((client.ready().await?, connection))
        })
        .await??;
        let request = Request::get(format!("https://{HOST}{path}"))
            .header(header::RANGE, range)
            .body(())?;
        let (response, send) = client.send_request(request, true)?;
        let response = tokio::time::timeout(READY_BOUND, response).await??;
        if response.status() != StatusCode::PARTIAL_CONTENT {
            return Ok(Err(response.status()));
        }
        Ok(Ok(Self {
            body: response.into_body(),
            send,
            _client: client,
            connection,
        }))
    }

    /// Reads `expected` from the body. Each piece that the client takes lets
    /// the server send as many bytes more. The time limit is for one piece.
    async fn read(&mut self, mut expected: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
        while !expected.is_empty() {
            let piece = self.next_piece().await?.ok_or("the body ended early")?;
            self.body.flow_control().release_capacity(piece.len())?;
            expected = expected
                .strip_prefix(&*piece)
                .ok_or("the body has other bytes")?;
        }
        Ok(())
    }

    /// The next piece of the body, or `None` at its end.
    async fn next_piece(&mut self) -> Result<Option<Bytes>, Box<dyn std::error::Error>> {
        let piece = tokio::time::timeout(READY_BOUND, self.body.data())
            .await
            .map_err(|_| format!("no piece of the body within {READY_BOUND:?}"))?;
        piece
            .transpose()
            .map_err(|error| format!("reading the body: {error}").into())
    }

    /// Whether the connection is open and the server has not reset the stream.
    /// This does not notice a body that has already ended.
    async fn is_held(&mut self) -> bool {
        let ended = std::future::poll_fn(|cx| Poll::Ready(self.send.poll_reset(cx).is_ready()));
        !ended.await && self.connection.is_open()
    }

    /// Ends the read. `unread` is the part of the body still to come.
    async fn end(&mut self, end: End, unread: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
        // Otherwise the server's own end would pass as the client's.
        assert!(self.is_held().await, "the read ended before {end:?}");
        match end {
            End::Read => {
                self.read(unread).await?;
                let more = self.next_piece().await?.map(|piece| piece.len());
                assert_eq!(more, None, "bytes after the end of the body");
            }
            End::Reset => self.send.send_reset(h2::Reason::CANCEL),
            End::Disconnect => {
                // `self` still owns the stream's handles. Dropping them would
                // send a reset.
                let closed = self.connection.close().await;
                assert!(
                    closed.as_ref().is_err_and(JoinError::is_cancelled),
                    "the connection ended early: {closed:?}"
                );
            }
        }
        Ok(())
    }
}

/// Whether every one of `reads` is still held.
async fn all_held(reads: &mut [HeldRead]) -> bool {
    for read in reads {
        if !read.is_held().await {
            return false;
        }
    }
    true
}

/// Reads all of `reads` to the end at the same time, and then closes their
/// connections. Each must get the whole `body`.
#[expect(
    clippy::disallowed_methods,
    reason = "one after the other, the reads would take more than a minute"
)]
async fn read_to_end(reads: Vec<HeldRead>, body: &Bytes) -> Result<(), Box<dyn std::error::Error>> {
    let mut tasks = tokio::task::JoinSet::new();
    for mut read in reads {
        let body = body.clone();
        tasks.spawn(async move {
            let ended = read.end(End::Read, &body).await;
            let ended = ended.map_err(|error| error.to_string());
            // The server should have no open stream to drain.
            let _cancelled = read.connection.close().await;
            ended
        });
    }
    while let Some(ended) = tasks.join_next().await {
        ended??;
    }
    Ok(())
}

/// The server pins the release's frame for one response. The counters that an
/// operator sees must show the pin until the client ends the read, and nothing
/// pinned or charged after that.
fn assert_unpinned_after(name: &str, end: End) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ShippedShield::new(name, None)?;
    let ReadyServer {
        child, addr, log, ..
    } = spawn_ready_server(
        fixture
            .command()
            .env(ENV_SHIELD_DELIVERY_PIN_CAP_BYTES, "1048576"),
        READY_BOUND,
    )?;
    let (path, range) = fixture.frame_target();
    let frame = &fixture.frame;
    let shows_pinned = |line: &str, pinned: u32| {
        [
            r#""requests":1"#.to_owned(),
            r#""verified_fills":1"#.to_owned(),
            r#""copied_out_bytes":0"#.to_owned(),
            r#""native_bytes":0"#.to_owned(),
            format!(r#""charged_bytes":{pinned}"#),
            format!(r#""delivery_pinned_bytes":{pinned}"#),
            format!(r#""peak_delivery_pinned_bytes":{}"#, frame.len),
        ]
        .iter()
        .all(|field| has_log_field(line, field))
    };
    fixture.runtime.block_on(async {
        let mut held = HeldRead::open(addr, &fixture.chain, &path, &range, 1)
            .await?
            .map_err(|status| format!("the frame read got {status}"))?;
        // With a window of one byte the server is one byte ahead of the
        // client. Two bytes before the end it still holds the last one.
        let (read, unread) = frame.bytes.split_at(frame.bytes.len() - 2);
        held.read(read).await?;
        let seen = captured(&log).len();
        // The server may have sampled the first event before the client read.
        let first =
            await_stats_line_after(&log, seen, |line| shows_pinned(line, frame.len)).await?;
        await_stats_line_after(&log, first, |line| shows_pinned(line, frame.len)).await?;

        let seen = captured(&log).len();
        held.end(end, unread).await?;
        await_stats_line_after(&log, seen, |line| shows_pinned(line, 0)).await?;
        assert_eq!(held.connection.is_open(), end != End::Disconnect, "{end:?}");
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    assert_sigterm_drained(child, &log)?;
    Ok(())
}

#[test]
fn shipped_shield_unpins_a_frame_after_a_slow_read() -> Result<(), Box<dyn std::error::Error>> {
    assert_unpinned_after("shipped-shield-slow-read", End::Read)
}

#[test]
fn shipped_shield_unpins_a_frame_after_a_stream_reset() -> Result<(), Box<dyn std::error::Error>> {
    assert_unpinned_after("shipped-shield-stream-reset", End::Reset)
}

#[test]
fn shipped_shield_unpins_a_frame_after_a_dropped_connection()
-> Result<(), Box<dyn std::error::Error>> {
    assert_unpinned_after("shipped-shield-dropped-connection", End::Disconnect)
}

/// Downloads that nobody reads fill the part of the read budget that bin
/// ranges may use, so the next one gets `503`. Each way to end a download
/// makes room for exactly one more. No counter shows this budget, so the test
/// sees it only in the answers to new downloads.
#[test]
fn shipped_server_returns_the_read_budget_of_each_ended_download()
-> Result<(), Box<dyn std::error::Error>> {
    /// The widest range that the server answers.
    const EXTENT: usize = 78_479_383;
    /// Bin ranges may use 15/16 of the limit of 1 GiB.
    const DOWNLOADS: usize = (1 << 30) / 16 * 15 / EXTENT;

    let dir = scratch_dir("shipped-read-budget");
    let (chain, key) = mint_into(dir.path());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let mut tasks = tokio::task::JoinSet::new();
    let origin = Arc::new(InMemory::new());
    let (endpoint, id, bin) = runtime.block_on(async {
        let bin = vec![0x71; EXTENT];
        let id = GrainId::of(&bin);
        GranaryStore::new(origin.clone())
            .put_bin(id.digest(), bin)
            .await?;
        let (_, bin) = release::only_bin(&origin).await?;
        let service = hyper::service::service_fn(move |request| s3_get(origin.clone(), request));
        let endpoint = start_origin(&mut tasks, service).await?;
        Ok::<_, Box<dyn std::error::Error>>((endpoint, id, bin))
    })?;
    let ReadyServer {
        child,
        addr,
        log,
        finished,
    } = spawn_ready_server(&mut s3_server_command(&chain, &key, endpoint), READY_BOUND)?;

    let path = format!("/bin/{}", id.digest_hex());
    let range = range_header(0, u32::try_from(EXTENT)?);
    let download = || HeldRead::open(addr, &chain, &path, &range, 65_535);
    runtime.block_on(async {
        let mut held = Vec::new();
        for _ in 0..DOWNLOADS {
            held.push(
                download()
                    .await?
                    .map_err(|status| format!("got {status}"))?,
            );
        }
        for end in [End::Read, End::Reset, End::Disconnect] {
            let full = download().await?.err();
            assert_eq!(
                full,
                Some(StatusCode::SERVICE_UNAVAILABLE),
                "before {end:?}"
            );
            let mut ended = held.pop().ok_or("no download is held")?;
            ended.end(end, &bin).await?;
            // The server sees a reset or a closed connection a moment later.
            let next = tokio::time::timeout(READY_BOUND, async {
                let mut poll = tokio::time::interval(Duration::from_millis(100));
                loop {
                    poll.tick().await;
                    match download().await? {
                        Ok(read) => break Ok::<_, Box<dyn std::error::Error>>(read),
                        Err(StatusCode::SERVICE_UNAVAILABLE) => {}
                        Err(status) => break Err(format!("got {status} after {end:?}").into()),
                    }
                }
            })
            .await
            .map_err(|_| format!("the budget did not come back after {end:?}"))??;
            assert_eq!(
                ended.connection.is_open(),
                end != End::Disconnect,
                "{end:?}"
            );
            // So the room came from the ended download and from no other one.
            assert!(
                all_held(&mut held).await,
                "another download ended before {end:?} made room"
            );
            held.push(next);
        }
        let full = download().await?.err();
        assert_eq!(full, Some(StatusCode::SERVICE_UNAVAILABLE), "at the end");
        // The client may see the end of a download later than its budget. A
        // whole body shows that the server held each of these until now.
        read_to_end(held, &bin).await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    assert_sigterm_drained(child, &log)?;
    finished.require_eof(READY_BOUND, &log, "");
    let log = captured(&log);
    let mut served: Vec<_> = log
        .lines()
        .filter(|line| has_log_field(line, r#""message":"served""#))
        .map(|line| {
            if has_log_field(line, r#""status":206"#) {
                206
            } else {
                assert!(has_log_field(line, r#""status":503"#), "{line}");
                assert!(has_log_field(line, r#""error":"unavailable""#), "{line}");
                503
            }
        })
        .collect();
    let answered = served.iter().filter(|status| **status == 206).count();
    assert_eq!(answered, DOWNLOADS + 3, "{log}");
    served.dedup();
    assert_eq!(served, [206, 503, 206, 503, 206, 503, 206, 503], "{log}");
    Ok(())
}
