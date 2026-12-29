// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

use http_body_util::Empty;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

/// What happens to a connection, in seconds from its start.
#[derive(Debug, Clone, Copy)]
enum Event {
    Begin(u64),
    End(u64),
    Received(u64),
}

/// The silence at the last [`Event::End`].
fn silence_after(events: &[Event]) -> Duration {
    let start = TokioSyncRuntime.now();
    let at = |seconds| start + Duration::from_secs(seconds);
    let mut silence = Silence::default();
    let mut last = Duration::ZERO;
    for event in events {
        match *event {
            Event::Begin(second) => silence.begin(at(second)),
            Event::End(second) => last = silence.end(at(second)),
            Event::Received(second) => silence.received(at(second)),
        }
    }
    last
}

#[tokio::test(start_paused = true)]
async fn only_the_time_with_a_waiting_request_counts_and_overlaps_count_once() {
    use Event::{Begin, End, Received};
    for (events, seconds) in [
        (vec![Begin(0), End(40)], 40),
        (vec![Begin(0), Begin(0), End(25), End(25)], 25),
        (vec![Begin(0), Begin(35), End(45)], 45),
        (vec![Begin(0), End(25), Begin(100), End(125)], 50),
        (vec![Begin(0), End(39), Begin(100), End(101)], 40),
        (vec![Begin(0), End(5), Begin(65), End(66)], 6),
        (vec![Begin(0), Received(30), End(60)], 30),
        (vec![Begin(0), End(39), Received(50), Begin(60), End(61)], 1),
        (vec![Begin(0), Begin(0), Received(9), End(20), End(30)], 21),
    ] {
        assert_eq!(
            silence_after(&events),
            Duration::from_secs(seconds),
            "{events:?}"
        );
    }
}

/// An answer that has no body ends its request at once, also while the caller
/// still holds the answer.
#[tokio::test]
async fn an_answer_without_a_body_that_the_caller_keeps_does_not_count() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let serving = async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(socket).await.unwrap();
        while let Some(Ok((_, mut answer))) = connection.accept().await {
            answer.send_response(Response::new(()), true).unwrap();
        }
    };
    let asking = async {
        let client = Client::builder(TokioExecutor::new())
            .http2_only(true)
            .build::<_, Empty<Bytes>>(SilenceConnector(HttpConnector::new_with_resolver(
                NameResolver::new(),
            )));
        let mut request = Request::head(format!("http://{address}/"))
            .body(Empty::new())
            .unwrap();
        let mut wait = RequestSilence::new(&mut request);
        let captured = wait.captured.clone();
        let mut response = client.request(request);
        let response = std::future::poll_fn(|cx| {
            let polled = Pin::new(&mut response).poll(cx);
            wait.observe();
            polled
        })
        .await
        .unwrap();
        let silence = wait
            .silence
            .clone()
            .expect("the request saw its connection");
        assert_eq!(silence.with(|silence, _| silence.outstanding), 1);
        let kept = ResponseBody::wrap(response, Some(wait));
        assert_eq!(silence.with(|silence, _| silence.outstanding), 0);
        assert!(captured.connection_metadata().is_some());
        drop(kept);
    };
    let mut serving = std::pin::pin!(serving);
    let mut asking = std::pin::pin!(asking);
    // The server first, so that it is polled for every answer.
    std::future::poll_fn(|cx| {
        assert!(serving.as_mut().poll(cx).is_pending(), "the server ended");
        asking.as_mut().poll(cx)
    })
    .await;
}
