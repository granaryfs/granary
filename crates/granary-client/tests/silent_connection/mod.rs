// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A connection whose peer goes silent while requests wait, on the paused
//! clock over real loopback connections.

use super::*;

/// A TCP proxy whose path can die without a FIN or RST: a connection it has
/// silenced keeps both sockets open and forwards nothing more either way.
struct Proxy {
    addr: SocketAddr,
    /// Connections accepted so far.
    accepted: Arc<AtomicUsize>,
    /// Connections numbered below this are silent.
    silenced: Arc<AtomicUsize>,
    /// Closes the silent connections that data has reached since they went
    /// silent. An idle one stays open.
    close: Arc<tokio::sync::Notify>,
    _accepting: AcceptTask,
}

/// Forward one direction until either socket ends. The first data on a silenced
/// path is dropped, and the path then waits for `close`.
async fn forward(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    silent: impl Fn() -> bool,
    close: Arc<tokio::sync::Notify>,
) {
    use tokio::io::AsyncWriteExt as _;
    let mut buffer = vec![0; 16 * 1024];
    while let Ok(read @ 1..) = from.read(&mut buffer).await {
        if silent() {
            close.notified().await;
            return;
        }
        if to
            .write_all(buffer.get(..read).unwrap_or_default())
            .await
            .is_err()
        {
            return;
        }
    }
}

/// Starts a [`Proxy`] in front of `server`.
async fn proxy(server: SocketAddr) -> Proxy {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));
    let accepted = Arc::new(AtomicUsize::new(0));
    let silenced = Arc::new(AtomicUsize::new(0));
    let close = Arc::new(tokio::sync::Notify::new());
    let (count, limit, closing) = (accepted.clone(), silenced.clone(), close.clone());
    let accepting = spawn_accepting(move |accept_error| async move {
        loop {
            let client = accept(&listener, &accept_error).await;
            let number = count.fetch_add(1, Ordering::SeqCst);
            let server = TcpStream::connect(server)
                .await
                .unwrap_or_else(|e| panic!("connect: {e}"));
            let (client_read, client_write) = client.into_split();
            let (server_read, server_write) = server.into_split();
            for (from, to) in [(client_read, server_write), (server_read, client_write)] {
                let limit = limit.clone();
                let silent = move || number < limit.load(Ordering::SeqCst);
                let _forwarding = spawn(forward(from, to, silent, closing.clone()));
            }
        }
    });
    Proxy {
        addr,
        accepted,
        silenced,
        close,
        _accepting: accepting,
    }
}

impl Proxy {
    /// A client that reaches the server with `pin` through this proxy.
    fn store(&self, pin: SpkiPin) -> Arc<HttpStore> {
        Arc::new(
            HttpStore::new(&base_url(self.addr), vec![pin], &AmbientNetwork)
                .unwrap_or_else(|e| panic!("http store: {e}")),
        )
    }

    /// Kill the path of every connection accepted so far.
    fn silence_all(&self) {
        self.silenced
            .store(self.accepted.load(Ordering::SeqCst), Ordering::SeqCst);
    }
}

/// One `max_seq` on the paused clock: whether it was answered, and the
/// virtual seconds it took.
async fn paused_read(store: &Arc<HttpStore>) -> (bool, u64) {
    let reader = store.clone();
    let started = virtual_now();
    let mut task = spawn(async move { reader.max_seq(VOLUME).await });
    settle_real(20).await;
    drive_to_completion(&mut task, Duration::from_mins(5)).await;
    let result = task.await.unwrap_or_else(|e| panic!("read task: {e}"));
    assert!(
        matches!(result, Ok(_) | Err(RootStoreError::Elapsed { .. })),
        "{result:?}"
    );
    (result.is_ok(), (virtual_now() - started).as_secs())
}

/// The path of the pooled connection dies without a sign, and the server
/// stays reachable for new connections. `gap` passes before each read.
async fn reads_after_a_silent_death(gap: Duration, reads: usize) -> Vec<(bool, u64, usize)> {
    let stub = stub_with_alpn(&[ALPN_H2], answering(|_| ok_body("00000000000000000007"))).await;
    let proxy = proxy(stub.addr).await;
    let store = proxy.store(stub.pin);
    warm_up(&store).await;
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 1);
    proxy.silence_all();
    tokio::time::pause();
    let mut seen = Vec::new();
    for _ in 0..reads {
        advance_settled(gap).await;
        let (answered, seconds) = paused_read(&store).await;
        seen.push((answered, seconds, proxy.accepted.load(Ordering::SeqCst)));
    }
    // Controls: the server answers a new client through the same proxy, and
    // the first client once its dead connection is closed under it.
    let fresh = paused_read(&proxy.store(stub.pin)).await;
    proxy.close.notify_waiters();
    settle_real(20).await;
    let reset = paused_read(&store).await;
    tokio::time::resume();
    assert_eq!((fresh.0, reset.0), (true, true), "controls");
    seen
}

/// Control: a gap over the pool's 4-minute idle limit drops the connection,
/// so the first read after it dials again.
#[tokio::test]
async fn a_read_after_the_idle_limit_leaves_a_silently_dead_connection() {
    let seen = reads_after_a_silent_death(Duration::from_mins(5), 1).await;
    assert!(seen[0].0, "{seen:?}");
}

/// A read that ran out of time proves the connection bad: the next one must
/// dial again. Three minutes between reads stay inside the idle limit.
#[tokio::test]
async fn a_read_after_an_elapsed_one_leaves_a_silently_dead_connection() {
    let busy = reads_after_a_silent_death(Duration::ZERO, 3).await;
    let spaced = reads_after_a_silent_death(Duration::from_mins(3), 5).await;
    for seen in [busy, spaced] {
        assert!(
            !seen[0].0,
            "premise: the first read has no answer: {seen:?}"
        );
        assert!(
            seen[1..].iter().all(|read| (read.0, read.2) == (true, 2)),
            "(answered, seconds, connections): {seen:?}"
        );
    }
}

/// The bin that [`h2_stub_silent`] never answers.
const PARKED: [u8; DIGEST_LEN] = [1; DIGEST_LEN];
/// The bin that [`h2_stub_silent`] sends in parts, one every 10 s.
const SLOW: [u8; DIGEST_LEN] = [2; DIGEST_LEN];
/// The bin that [`h2_stub_silent`] sends whole, after a minute of silence.
const LATE: [u8; DIGEST_LEN] = [3; DIGEST_LEN];
/// Long enough for a deadline of 109 s.
const BIN_LEN: u32 = 4 * 1024 * 1024;

/// A stub that answers `max_seq` at once, sends half of a root, treats the
/// three bins above as they say, and pings each connection every `ping`.
/// Returns its count of accepted connections too.
async fn h2_stub_silent(ping: Option<Duration>) -> (H2Stub, Arc<AtomicUsize>) {
    let (listener, acceptor, pin) = h2_only_listener().await;
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = connections.clone();
    let accepting = spawn_accepting(move |accept_error| async move {
        loop {
            let sock = accept(&listener, &accept_error).await;
            accepted.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let _served = spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                if let (Some(every), Some(mut pings)) = (ping, conn.ping_pong()) {
                    let _pinging = spawn(async move {
                        loop {
                            park_for(every).await;
                            if pings.ping(h2::Ping::opaque()).await.is_err() {
                                return;
                            }
                        }
                    });
                }
                while let Some(Ok((request, respond))) = conn.accept().await {
                    let _handled = spawn(h2_silent_reply(request, respond));
                }
            });
        }
    });
    (
        H2Stub {
            addr,
            pin,
            _accepting: accepting,
        },
        connections,
    )
}

/// One request's answer from [`h2_stub_silent`].
async fn h2_silent_reply(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
) {
    if is_warm_up(&request) {
        let (resp, body) = warm_up_answer();
        h2_send(&mut respond, resp, body);
        return;
    }
    let path = request.uri().path().to_owned();
    if path.ends_with(&"01".repeat(DIGEST_LEN)) {
        std::future::pending::<()>().await;
    }
    let (resp, body) = h2_default_answer(&request);
    if path.ends_with(&"03".repeat(DIGEST_LEN)) {
        park_for(Duration::from_mins(1)).await;
        h2_send(&mut respond, resp, body);
        return;
    }
    let Ok(mut send) = respond.send_response(resp, false) else {
        return;
    };
    if path.contains("/root/") {
        let _ = send.send_data(Bytes::from_static(b"half"), false);
        std::future::pending::<()>().await;
    }
    let parts = body.chunks(body.len().div_ceil(9).max(1));
    let last = parts.len().saturating_sub(1);
    for (index, part) in parts.enumerate() {
        park_for(Duration::from_secs(10)).await;
        if send
            .send_data(Bytes::copy_from_slice(part), index == last)
            .is_err()
        {
            return;
        }
    }
}

/// Start a read of `bin` and let it reach the stub.
async fn started_read(
    store: &Arc<HttpStore>,
    bin: [u8; DIGEST_LEN],
) -> JoinHandle<Result<Vec<u8>, RootStoreError>> {
    let reader = store.clone();
    let task = spawn(async move { reader.get_bin_range(&bin, 0, BIN_LEN).await });
    settle_real(20).await;
    task
}

/// Give up a read that has no answer yet, and wait until it is gone.
async fn give_up(read: JoinHandle<Result<Vec<u8>, RootStoreError>>) {
    read.abort();
    let ended = read.await;
    assert!(
        ended
            .as_ref()
            .is_err_and(tokio::task::JoinError::is_cancelled),
        "premise: the read has no answer: {ended:?}"
    );
}

/// Requests that start together, or one after the other, and are given up by
/// their callers. Each row: how many start together, the seconds until they
/// are given up in each round, and whether the connection is retired.
#[tokio::test]
async fn given_up_requests_add_up_unless_they_overlap() {
    for (together, rounds, retired) in [
        (1, &[25, 25][..], true),
        (2, &[25], false),
        (1, &[5, 1], false),
        (1, &[35], false),
        (1, &[35, 6], true),
    ] {
        let (stub, connections) = h2_stub_silent(None).await;
        let store = Arc::new(stub.store());
        warm_up(&store).await;
        tokio::time::pause();
        for seconds in rounds {
            let mut reads = Vec::new();
            for _ in 0..together {
                reads.push(started_read(&store, PARKED).await);
            }
            advance_settled(Duration::from_secs(*seconds)).await;
            for read in reads {
                give_up(read).await;
            }
            advance_settled(Duration::from_mins(1)).await;
        }
        let next = paused_read(&store).await;
        tokio::time::resume();
        assert_eq!(
            (next.0, connections.load(Ordering::SeqCst)),
            (true, 1 + usize::from(retired)),
            "{together} together, given up after {rounds:?} s"
        );
    }
}

#[tokio::test]
async fn a_connection_that_still_receives_pings_is_kept() {
    let (stub, connections) = h2_stub_silent(Some(Duration::from_secs(20))).await;
    let store = Arc::new(stub.store());
    warm_up(&store).await;
    tokio::time::pause();
    let read = started_read(&store, PARKED).await;
    advance_settled(Duration::from_mins(1)).await;
    give_up(read).await;
    let next = paused_read(&store).await;
    tokio::time::resume();
    assert_eq!((next.0, connections.load(Ordering::SeqCst)), (true, 1));
}

/// The parked read is given up while another one still receives its bytes.
#[tokio::test]
async fn a_slow_download_beside_a_read_without_an_answer_completes() {
    let (stub, connections) = h2_stub_silent(None).await;
    let store = Arc::new(stub.store());
    warm_up(&store).await;
    tokio::time::pause();
    let mut slow = started_read(&store, SLOW).await;
    let parked = started_read(&store, PARKED).await;
    advance_settled(Duration::from_secs(55)).await;
    assert!(!slow.is_finished(), "premise");
    give_up(parked).await;
    let next = paused_read(&store).await;
    drive_to_completion(&mut slow, Duration::from_secs(50)).await;
    tokio::time::resume();
    let bytes = slow.await.unwrap().unwrap();
    assert_eq!(bytes.len(), usize::try_from(BIN_LEN).unwrap());
    assert_eq!((next.0, connections.load(Ordering::SeqCst)), (true, 1));
}

/// Retiring a connection does not cut the other request on it.
#[tokio::test]
async fn a_request_on_a_retired_connection_still_gets_its_answer() {
    let (stub, connections) = h2_stub_silent(None).await;
    let store = Arc::new(stub.store());
    warm_up(&store).await;
    tokio::time::pause();
    let mut late = started_read(&store, LATE).await;
    let parked = started_read(&store, PARKED).await;
    advance_settled(Duration::from_secs(45)).await;
    give_up(parked).await;
    let next = paused_read(&store).await;
    assert!(!late.is_finished(), "premise: the other read still waits");
    assert_eq!((next.0, connections.load(Ordering::SeqCst)), (true, 2));
    drive_to_completion(&mut late, Duration::from_secs(50)).await;
    tokio::time::resume();
    let bytes = late.await.unwrap().unwrap();
    assert_eq!(bytes.len(), usize::try_from(BIN_LEN).unwrap());
    assert_eq!(
        connections.load(Ordering::SeqCst),
        2,
        "nothing dialled again"
    );
}

#[tokio::test]
async fn an_answer_that_stops_half_way_retires_the_connection() {
    let (stub, connections) = h2_stub_silent(None).await;
    let store = Arc::new(stub.store());
    warm_up(&store).await;
    tokio::time::pause();
    let reader = store.clone();
    let mut read = spawn(async move { reader.get_root(VOLUME, 1).await });
    settle_real(20).await;
    drive_to_completion(&mut read, Duration::from_mins(1)).await;
    let read = read.await.unwrap();
    assert!(
        matches!(read, Err(RootStoreError::Elapsed { .. })),
        "premise: {read:?}"
    );
    let next = paused_read(&store).await;
    tokio::time::resume();
    assert_eq!((next.0, connections.load(Ordering::SeqCst)), (true, 2));
}

/// The upload of a root dies with its connection: the check whether it landed
/// gets its answer over a new one.
#[tokio::test]
async fn the_check_after_a_dead_root_upload_uses_a_new_connection() {
    let prepared = prepared_for_a_trivial_tree(0x31).await;
    let deadline = SEAM_DEADLINE_BASE
        + Duration::from_secs(prepared.root_bytes.len() as u64 / SEAM_FLOOR_RATE_BYTES_PER_SEC);
    let (stub, checks) = h2_stub_root_deadline(RootPutBehavior::ParkVacant).await;
    let proxy = proxy(stub.addr).await;
    let store = proxy.store(stub.pin);
    warm_up(&store).await;
    proxy.silence_all();
    tokio::time::pause();
    let remote = store.clone();
    let commit = spawn(async move { granary_client::commit(&*remote, prepared).await });
    settle_real(20).await;
    // The upload runs into its limit. The check then connects and is answered
    // over real sockets.
    drive_past_cut(&commit, deadline).await;
    tokio::time::resume();
    let result = commit.await.unwrap();
    assert!(
        matches!(result, Err(PublishError::Unresolved { .. })),
        "the check found no root: {result:?}"
    );
    assert_eq!(
        (
            checks.load(Ordering::SeqCst),
            proxy.accepted.load(Ordering::SeqCst)
        ),
        (1, 2)
    );
}
