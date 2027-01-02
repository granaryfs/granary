// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::http_client`. The redirect behaviour itself is
//! tested end to end through each caller's own builder: the client's
//! `route/tests.rs` and the server's `config/tests.rs`.

use std::time::Duration;

use object_store::client::{HttpRequestBody, HttpResponseBody};
use object_store::{ClientConfigKey, ClientOptions};
use reqwest::{Method, StatusCode, header};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;

use super::*;

// Pins the 64 KiB contract independently of the implementation.
const ERROR_LIMIT: usize = 65_536;

/// Builds the request shared by the response-policy tests.
fn response_request(method: Method, range: bool) -> HttpRequest {
    let mut request = HttpRequest::new(HttpRequestBody::empty());
    *request.method_mut() = method;
    if range {
        request
            .headers_mut()
            .insert(header::RANGE, "bytes=0-45".parse().unwrap());
    }
    if request.method() == Method::PUT {
        request
            .headers_mut()
            .insert(header::IF_NONE_MATCH, "*".parse().unwrap());
    }
    request
}

/// Serves one HTTP response and checks that the transport sends once and closes.
async fn response_exchange(
    mut request: HttpRequest,
    response_head: &str,
    response_body: &[u8],
) -> Result<(StatusCode, header::HeaderMap, Vec<u8>), HttpError> {
    use std::future::Future as _;
    use std::pin::pin;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    *request.uri_mut() = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let client = SingleSendConnector
        .connect(
            &ClientOptions::default()
                .with_allow_http(true)
                .with_timeout_disabled(),
        )
        .unwrap();
    let method = request.method().clone();
    let expected_headers = request.headers().clone();
    let serve = async {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line, format!("{method} / HTTP/1.1\r\n"));
        let mut observed_headers = header::HeaderMap::new();
        loop {
            line.clear();
            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            if expected_headers.contains_key(name) {
                let name = header::HeaderName::try_from(name).unwrap();
                observed_headers.append(name, value.trim().parse().unwrap());
            }
        }
        assert_eq!(observed_headers, expected_headers);
        let response = [response_head.as_bytes(), response_body].concat();
        stream.write_all(&response).await.unwrap();
        // For an open-ended chunked body this also proves the client stopped
        // without requesting the next chunk or waiting for a terminating chunk.
        match stream.read(&mut [0; 1]).await {
            Ok(0) => (),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => (),
            other => panic!("expected the client to close its only connection: {other:?}"),
        }
    };
    let send = async {
        let (parts, body) = client.execute(request).await?.into_parts();
        Ok((parts.status, parts.headers, body.bytes().await?.to_vec()))
    };
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut serve = pin!(serve);
        let mut send = pin!(send);
        let mut served = false;
        let result = poll_fn(|cx| {
            if !served {
                served = serve.as_mut().poll(cx).is_ready();
            }
            send.as_mut().poll(cx)
        })
        .await;
        if !served {
            serve.await;
        }
        result
    })
    .await
    .expect("single HTTP exchange timed out");
    let next =
        poll_fn(|cx| std::task::Poll::Ready(pin!(listener.accept()).poll(cx).is_pending())).await;
    assert!(next, "the transport opened a second connection");
    result
}

/// A 307 with an unfinished body returns its head on both request paths.
#[tokio::test]
async fn single_send_returns_unfinished_redirect_over_http() {
    let head =
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: /other\r\nTransfer-Encoding: chunked\r\n\r\n";
    for method in [Method::PUT, Method::GET] {
        let (status, headers, body) =
            response_exchange(response_request(method, false), head, b"1\r\nx\r\n")
                .await
                .unwrap();
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(headers[header::LOCATION], "/other");
        assert_eq!(headers[header::TRANSFER_ENCODING], "chunked");
        assert!(body.is_empty());
    }
}

/// A range response can look like a complete object if only length is checked.
#[tokio::test]
async fn single_send_refuses_partial_full_get_over_http() {
    let body = [b'x'; 46];
    for status in ["206 Partial Content", "200 OK"] {
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Range: bytes 0-45/100\r\nContent-Length: 46\r\n\r\n"
        );
        let err = response_exchange(response_request(Method::GET, false), &head, &body)
            .await
            .expect_err(status);
        assert_eq!(err.kind(), HttpErrorKind::Decode);
    }
}

/// Ranged GET, ordinary GET, and a response to another method keep their bytes.
#[tokio::test]
async fn single_send_preserves_other_success_responses_over_http() {
    let body = [b'x'; 46];
    for (method, range, status, fields, expected) in [
        (
            Method::GET,
            true,
            "206 Partial Content",
            "Content-Range: bytes 0-45/100\r\n",
            StatusCode::PARTIAL_CONTENT,
        ),
        (Method::GET, false, "200 OK", "", StatusCode::OK),
        (
            Method::POST,
            false,
            "200 OK",
            "Content-Range: bytes 0-45/100\r\n",
            StatusCode::OK,
        ),
    ] {
        let head = format!("HTTP/1.1 {status}\r\n{fields}Content-Length: 46\r\n\r\n");
        let (status, headers, got) =
            response_exchange(response_request(method, range), &head, &body)
                .await
                .unwrap();
        assert_eq!(status, expected);
        assert_eq!(headers[header::CONTENT_LENGTH], "46");
        assert_eq!(
            headers.contains_key(header::CONTENT_RANGE),
            !fields.is_empty()
        );
        assert_eq!(got, body);
    }
}

/// Stops an open-ended chunked response as soon as the byte budget is spent.
#[tokio::test]
async fn single_send_stops_reading_an_endless_error_over_http() {
    let head = "HTTP/1.1 500 Internal Server Error\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut chunk = format!("{ERROR_LIMIT:x}\r\n").into_bytes();
    chunk.extend(vec![b'x'; ERROR_LIMIT]);
    chunk.extend_from_slice(b"\r\n");
    let (status, _, bytes) = response_exchange(response_request(Method::POST, false), head, &chunk)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(bytes, vec![b'x'; ERROR_LIMIT]);
}

/// Keeps an exact error body and adjusts the length of one that was cut.
#[tokio::test]
async fn single_send_caps_error_bodies_over_http() {
    for size in [ERROR_LIMIT, ERROR_LIMIT + 1] {
        let body = vec![b'x'; size];
        let head = format!("HTTP/1.1 500 Internal Server Error\r\nContent-Length: {size}\r\n\r\n");
        let (status, headers, bytes) =
            response_exchange(response_request(Method::GET, false), &head, &body)
                .await
                .unwrap();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(headers[header::CONTENT_LENGTH], "65536");
        assert_eq!(bytes, vec![b'x'; ERROR_LIMIT]);
    }
}

/// Supplies a single response without requiring a socket, including on sandboxed hosts.
#[derive(Debug)]
struct OneResponse(std::sync::Mutex<Option<HttpResponse>>);

impl HttpService for OneResponse {
    fn call<'a, 'f>(
        &'a self,
        _: HttpRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<HttpResponse, HttpError>> + Send + 'f>,
    >
    where
        'a: 'f,
        Self: 'f,
    {
        Box::pin(async {
            Ok(self
                .0
                .lock()
                .unwrap()
                .take()
                .expect("sent a second request"))
        })
    }
}

/// Builds the same policy around a one-response transport for a socket-free assertion.
fn response_client(response: HttpResponse) -> HttpClient {
    HttpClient::new(SingleSendService(HttpClient::new(OneResponse(
        std::sync::Mutex::new(Some(response)),
    ))))
}

/// Installs a scripted client as the SDK's transport.
#[derive(Debug)]
struct ResponseConnector(HttpClient);

impl HttpConnector for ResponseConnector {
    /// Shares the scripted client with the SDK.
    fn connect(&self, _: &ClientOptions) -> object_store::Result<HttpClient> {
        Ok(self.0.clone())
    }
}

/// Builds an S3 client that runs the single-send policy on one scripted GET reply.
fn single_send_s3(status: StatusCode) -> object_store::aws::AmazonS3 {
    use object_store::aws::AmazonS3Builder;

    let mut response = HttpResponse::new(HttpResponseBody::from(b"fixture".to_vec()));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_LENGTH, 7.into());
    headers.insert(header::ETAG, header::HeaderValue::from_static("\"e\""));
    headers.insert(
        header::LAST_MODIFIED,
        header::HeaderValue::from_static("Thu, 01 Jan 2026 00:00:00 GMT"),
    );
    AmazonS3Builder::new()
        .with_http_connector(ResponseConnector(response_client(response)))
        .with_bucket_name("scratch")
        .with_skip_signature(true)
        .with_retry(object_store::RetryConfig {
            max_retries: 0,
            ..Default::default()
        })
        .build()
        .unwrap()
}

/// A 206 without Content-Range must fail the full GET before the SDK accepts its metadata.
#[tokio::test]
async fn single_send_rejects_partial_full_get_through_sdk() {
    use object_store::{ObjectStoreExt as _, path::Path};

    let error = single_send_s3(StatusCode::PARTIAL_CONTENT)
        .get(&Path::from("key"))
        .await
        .expect_err("the SDK accepted HTTP 206 as a complete object");
    assert!(
        error.to_string().contains("full GET requires HTTP 200"),
        "{error:?}"
    );
}

/// An ordinary full GET returns the complete object through the SDK.
#[tokio::test]
async fn single_send_accepts_full_get_through_sdk() {
    use object_store::{ObjectStoreExt as _, path::Path};

    let result = single_send_s3(StatusCode::OK)
        .get(&Path::from("key"))
        .await
        .unwrap();
    assert_eq!(result.bytes().await.unwrap().as_ref(), b"fixture");
}

/// A full GET requires status 200 even when no Content-Range field is present.
#[tokio::test]
async fn single_send_rejects_incomplete_full_get() {
    let mut accepted = Vec::new();
    for status in [
        StatusCode::ACCEPTED,
        StatusCode::PARTIAL_CONTENT,
        StatusCode::IM_USED,
    ] {
        let mut response = HttpResponse::new(HttpResponseBody::from(vec![b'x'; 46]));
        *response.status_mut() = status;
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, 46.into());
        match response_client(response)
            .execute(response_request(Method::GET, false))
            .await
        {
            Ok(_) => accepted.push(status),
            Err(error) => assert_eq!(error.kind(), HttpErrorKind::Decode, "{status}"),
        }
    }
    assert!(accepted.is_empty(), "full GET accepted {accepted:?}");
}

/// Returning a redirect preserves its headers and discards even a complete body.
#[tokio::test]
async fn single_send_discards_redirect_body() {
    for method in [Method::PUT, Method::GET] {
        let mut response = HttpResponse::new(HttpResponseBody::from(vec![b'x']));
        *response.status_mut() = StatusCode::TEMPORARY_REDIRECT;
        response
            .headers_mut()
            .insert(header::LOCATION, "/other".parse().unwrap());
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, 1.into());
        let (parts, body) = response_client(response)
            .execute(response_request(method, false))
            .await
            .unwrap()
            .into_parts();
        assert_eq!(parts.status, StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(parts.headers[header::LOCATION], "/other");
        assert_eq!(parts.headers[header::CONTENT_LENGTH], "1");
        assert!(body.bytes().await.unwrap().is_empty(), "kept redirect body");
    }
}

/// A successful full GET with a Content-Range field also fails before body consumption.
#[tokio::test]
async fn single_send_rejects_content_range_on_full_get() {
    let mut response = HttpResponse::new(HttpResponseBody::from(vec![b'x'; 46]));
    response
        .headers_mut()
        .insert(header::CONTENT_RANGE, "bytes 0-45/100".parse().unwrap());
    let error = response_client(response)
        .execute(response_request(Method::GET, false))
        .await
        .expect_err("full GET accepted a Content-Range field");
    assert_eq!(error.kind(), HttpErrorKind::Decode);
}

/// Bounds the decoded diagnostic and retains its status and classification headers.
#[tokio::test]
async fn single_send_caps_error_body_prefix() {
    for (size, expected) in [
        (7, 7),
        (ERROR_LIMIT, ERROR_LIMIT),
        (ERROR_LIMIT + 1, ERROR_LIMIT),
    ] {
        let mut response = HttpResponse::new(HttpResponseBody::from(vec![b'x'; size]));
        *response.status_mut() = StatusCode::CONFLICT;
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, size.into());
        response
            .headers_mut()
            .insert("x-amz-request-id", "fixture".parse().unwrap());
        let (parts, body) = response_client(response)
            .execute(response_request(Method::PUT, false))
            .await
            .unwrap()
            .into_parts();
        assert_eq!(parts.status, StatusCode::CONFLICT);
        assert_eq!(parts.headers["x-amz-request-id"], "fixture");
        assert_eq!(body.bytes().await.unwrap().as_ref(), vec![b'x'; expected]);
        assert_eq!(parts.headers[header::CONTENT_LENGTH], expected.to_string());
    }
}

/// A cap through a UTF-8 character must preserve the diagnostic's HTTP status in the SDK.
#[tokio::test]
async fn single_send_keeps_error_prefix_valid_at_a_split_character() {
    for (length, chunked) in [("65537", false), ("65536", true), ("65537, 65537", false)] {
        let mut bytes = vec![b'x'; ERROR_LIMIT - 1];
        bytes.extend_from_slice("é".as_bytes());
        let mut response = HttpResponse::new(HttpResponseBody::from(bytes));
        *response.status_mut() = StatusCode::FORBIDDEN;
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, length.parse().unwrap());
        if chunked {
            response
                .headers_mut()
                .insert(header::TRANSFER_ENCODING, "chunked".parse().unwrap());
        }
        let (parts, body) = response_client(response)
            .execute(response_request(Method::GET, false))
            .await
            .unwrap()
            .into_parts();
        assert_eq!(parts.status, StatusCode::FORBIDDEN);
        assert_eq!(parts.headers[header::CONTENT_LENGTH], "65535");
        assert_eq!(
            body.bytes().await.unwrap().as_ref(),
            vec![b'x'; ERROR_LIMIT - 1]
        );
    }
}

/// Preserves invalid UTF-8 that was sent by the peer rather than split by the cap.
#[tokio::test]
async fn single_send_preserves_invalid_error_bytes() {
    for (length, invalid_byte) in [("65536", 0xc3), ("65537", 0xff)] {
        let mut bytes = vec![b'x'; ERROR_LIMIT - 1];
        bytes.push(invalid_byte);
        let mut response = HttpResponse::new(HttpResponseBody::from(bytes.clone()));
        *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, length.parse().unwrap());
        let (_, body) = response_client(response)
            .execute(response_request(Method::GET, false))
            .await
            .unwrap()
            .into_parts();
        assert_eq!(body.bytes().await.unwrap().as_ref(), bytes);
    }
}

#[test]
fn durations_in_object_stores_printed_form_parse() {
    for (text, want) in [
        ("30s", Duration::from_secs(30)),
        ("5s", Duration::from_secs(5)),
        ("1s 500ms", Duration::from_millis(1500)),
        ("2m", Duration::from_mins(2)),
        ("1h 1m 1s", Duration::from_secs(3661)),
        ("250us", Duration::from_micros(250)),
        ("1day 2h", Duration::from_hours(26)),
    ] {
        assert_eq!(parse_duration(text), Ok(want), "{text}");
    }
}

#[test]
fn a_duration_this_parser_cannot_read_is_refused_not_guessed() {
    for text in [
        "",
        "30",
        "s",
        "30 s",
        "1.5s",
        "30sec",
        "-1s",
        "30s,",
        "213503982334602days",
        "18446744073709551615s 1s",
    ] {
        assert!(parse_duration(text).is_err(), "{text:?} was accepted");
    }
}

/// The option sets `object_store` passes: a caller's own (a request timeout
/// over the defaults), and the metadata endpoint's overrides of it (plain HTTP,
/// a one-second connect timeout). Both must build. Each caller's exact options
/// are also built through its own builder, in its own tests.
#[test]
fn a_callers_options_and_the_metadata_overrides_both_build() {
    let caller = ClientOptions::default().with_timeout(Duration::from_secs(30));
    assert!(
        client(&caller, false).is_ok(),
        "{:?}",
        client(&caller, false).err()
    );
    let metadata = caller
        .clone()
        .with_allow_http(true)
        .with_connect_timeout(Duration::from_secs(1));
    assert!(
        client(&metadata, false).is_ok(),
        "{:?}",
        client(&metadata, false).err()
    );
}

/// Single-send clients require HTTP/1-only, the default in `object_store`.
#[test]
fn single_send_requires_http1_only() {
    let options = ClientOptions::default();
    assert!(SingleSendConnector.connect(&options).is_ok());
    let options = options.with_config(ClientConfigKey::Http1Only, "false");
    let error = SingleSendConnector
        .connect(&options)
        .expect_err("single-send must refuse HTTP/2 negotiation");
    assert!(error.to_string().contains("HTTP/1-only"), "{error}");
}

/// Checks the ALPN sent on the wire by both connector configurations.
#[tokio::test]
async fn single_send_offers_http1_only_in_alpn() {
    let options = ClientOptions::default();
    let single_send = SingleSendConnector.connect(&options).unwrap();
    let control = NoRedirectConnector
        .connect(&options.with_config(ClientConfigKey::Http1Only, "false"))
        .unwrap();

    let hello = read_client_hello(&single_send).await;
    let protocols = client_hello_alpn(&hello);
    assert_eq!(protocols, [b"http/1.1".as_slice()]);

    let hello = read_client_hello(&control).await;
    let protocols = client_hello_alpn(&hello);
    assert!(protocols.contains(&b"h2".as_slice()), "{protocols:?}");
}

/// Captures the pinned client's first TLS record and closes the socket to abort the request.
async fn read_client_hello(client: &HttpClient) -> Vec<u8> {
    use std::future::{Future as _, poll_fn};
    use std::pin::pin;

    use object_store::client::{HttpRequest, HttpRequestBody};
    use tokio::io::AsyncReadExt as _;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut request = HttpRequest::new(HttpRequestBody::empty());
    *request.uri_mut() = format!("https://{}/", listener.local_addr().unwrap())
        .try_into()
        .unwrap();
    let read = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 22, "TLS handshake record");
        let _legacy_version = stream.read_u16().await.unwrap();
        let length = usize::from(stream.read_u16().await.unwrap());
        let mut record = vec![0; length];
        stream.read_exact(&mut record).await.unwrap();
        record
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut send = pin!(client.execute(request));
        let mut read = pin!(read);
        let record = poll_fn(|cx| {
            assert!(
                send.as_mut().poll(cx).is_pending(),
                "request ended before the ClientHello"
            );
            read.as_mut().poll(cx)
        })
        .await;
        assert!(send.await.is_err(), "the peer closes after the ClientHello");
        record
    })
    .await
    .expect("TLS ClientHello exchange timed out")
}

/// Extracts the RFC 7301 ALPN list from a complete `ClientHello` record.
#[track_caller]
fn client_hello_alpn(record: &[u8]) -> Vec<&[u8]> {
    use granary_core::encoding::Cursor;

    let mut hello = Cursor::new(record);
    let header = hello.u32().unwrap();
    assert_eq!(header >> 24, 1, "ClientHello");
    assert_eq!(
        usize::try_from(header & 0xff_ffff).unwrap(),
        hello.remaining()
    );
    hello.take(2 + 32).unwrap(); // legacy version and random
    let session_id = usize::from(hello.u8().unwrap());
    hello.take(session_id).unwrap();
    let cipher_suites = usize::from(hello.u16().unwrap());
    hello.take(cipher_suites).unwrap();
    let compression_methods = usize::from(hello.u8().unwrap());
    hello.take(compression_methods).unwrap();
    let length = usize::from(hello.u16().unwrap());
    let mut extensions = Cursor::new(hello.take(length).unwrap());
    hello.finish().unwrap();
    while extensions.remaining() > 0 {
        let kind = extensions.u16().unwrap();
        let length = usize::from(extensions.u16().unwrap());
        let body = extensions.take(length).unwrap();
        if kind == 16 {
            let mut alpn = Cursor::new(body);
            let length = usize::from(alpn.u16().unwrap());
            let mut list = Cursor::new(alpn.take(length).unwrap());
            alpn.finish().unwrap();
            let mut protocols = Vec::new();
            while list.remaining() > 0 {
                let length = usize::from(list.u8().unwrap());
                protocols.push(list.take(length).unwrap());
            }
            return protocols;
        }
    }
    panic!("ClientHello omitted ALPN");
}

/// An option the connector does not reproduce is refused, naming it, rather
/// than silently dropped.
#[test]
fn an_option_this_connector_does_not_apply_is_refused_by_name() {
    for (key, value) in [
        (ClientConfigKey::ProxyUrl, "http://proxy.invalid:3128"),
        (ClientConfigKey::AllowInvalidCertificates, "true"),
        (ClientConfigKey::Http2Only, "true"),
        (ClientConfigKey::UserAgent, "someone-else/1.0"),
        (ClientConfigKey::ReadTimeout, "10s"),
    ] {
        let options = ClientOptions::default().with_config(key, value);
        let reason = client(&options, false).expect_err("an unsupported option must refuse");
        assert!(reason.contains(&format!("{key:?}")), "{reason}");
    }
}

/// Every `ClientConfigKey` `object_store` 0.14.1 defines is either applied by
/// this connector, ignored by design, or refused when set — and each refused
/// key really refuses. A key on none of the three lists is one the connector
/// would drop in silence. (`ClientConfigKey` is `#[non_exhaustive]`, so this
/// list is restated on an `object_store` upgrade — see the module doc.)
#[test]
fn every_client_option_is_applied_ignored_by_design_or_refused() {
    use ClientConfigKey as K;
    let applied = [
        K::AllowHttp,
        K::Timeout,
        K::ConnectTimeout,
        K::Http1Only,
        K::PoolMaxIdlePerHost,
    ];
    // Not client settings (content type) or a documented loss (DNS shuffle).
    let ignored = [K::DefaultContentType, K::RandomizeAddresses];
    let every = [
        K::AllowHttp,
        K::AllowInvalidCertificates,
        K::NoSystemCertificates,
        K::ConnectTimeout,
        K::DefaultContentType,
        K::Http1Only,
        K::Http2KeepAliveInterval,
        K::Http2KeepAliveTimeout,
        K::Http2KeepAliveWhileIdle,
        K::Http2MaxFrameSize,
        K::Http2Only,
        K::PoolIdleTimeout,
        K::PoolMaxIdlePerHost,
        K::ProxyUrl,
        K::ProxyCaCertificate,
        K::ProxyExcludes,
        K::RandomizeAddresses,
        K::ReadTimeout,
        K::Timeout,
        K::UserAgent,
    ];
    for key in every {
        let places = usize::from(applied.contains(&key))
            + usize::from(ignored.contains(&key))
            + usize::from(UNSUPPORTED.iter().any(|(k, _)| *k == key));
        assert_eq!(places, 1, "{key:?} is on {places} lists, not exactly one");
    }
    for (key, default) in UNSUPPORTED {
        let set = match default {
            "false" => "true",
            _ if matches!(key, K::Http2MaxFrameSize) => "7",
            _ if format!("{key:?}").contains("Timeout")
                || format!("{key:?}").contains("Interval") =>
            {
                "10s"
            }
            _ => "http://x.invalid",
        };
        let options = ClientOptions::default().with_config(key, set);
        let reason = client(&options, false).expect_err("a refused option must refuse");
        assert!(reason.contains(&format!("{key:?}")), "{key:?}: {reason}");
    }
}

/// The lists above, `UNSUPPORTED` and `USER_AGENT` are all stated for one
/// `object_store` version, and `ClientConfigKey` is `#[non_exhaustive]`, so a
/// key an upgrade adds would fall on no list and be dropped without an error.
/// This row fails on any other locked version, so an upgrade cannot land
/// without the re-read the module doc asks for: restate the lists and the user
/// agent, then this version.
#[test]
fn the_connector_is_stated_for_the_locked_object_store_version() {
    const LOCK: &str = include_str!("../../../../Cargo.lock");
    let versions: Vec<&str> = LOCK
        .split("[[package]]")
        .filter(|block| block.contains("\nname = \"object_store\"\n"))
        .filter_map(|block| {
            block
                .lines()
                .find_map(|l| l.strip_prefix("version = \""))
                .and_then(|v| v.strip_suffix('"'))
        })
        .collect();
    assert_eq!(
        versions,
        ["0.14.1"],
        "object_store is not locked at exactly the version this connector was \
         written against: re-read ClientOptions::client and the ClientConfigKey \
         list, restate UNSUPPORTED and USER_AGENT, then this row"
    );
    assert_eq!(USER_AGENT, "object_store/0.14.1");
}

/// No ambient proxy matcher is installed. reqwest's `Client` Debug output lists
/// `proxies` exactly when a matcher is installed, and without `no_proxy` the
/// ambient one always is, whatever the environment holds, so this needs no
/// environment writes. The control is a plain default builder, whose only
/// matcher is that ambient one: it must show `proxies`, so a change to
/// reqwest's Debug output, or to its default, cannot make the first assertion
/// pass vacuously.
#[test]
fn the_client_installs_no_ambient_proxy() {
    let ours = format!(
        "{:?}",
        client(&ClientOptions::default(), false).expect("the default options build")
    );
    assert!(
        !ours.contains("proxies"),
        "a proxy matcher is installed: {ours}"
    );
    let ambient_only = format!(
        "{:?}",
        reqwest::Client::builder()
            .build()
            .expect("a default client")
    );
    assert!(
        ambient_only.contains("proxies"),
        "POSITIVE CONTROL FAILED: a default client's ambient matcher does not show in \
         Debug, so the row above cannot see one: {ambient_only}"
    );
}

/// Checks the pinned reqwest redirect policy without needing a listening socket.
#[test]
fn single_send_connector_disables_redirects() {
    let control = HttpClient::new(reqwest::Client::builder().build().unwrap());
    let client = SingleSendConnector
        .connect(&ClientOptions::default())
        .unwrap();
    let disabled = format!("{:?}", reqwest::redirect::Policy::none());
    assert!(!format!("{control:?}").contains(&disabled));
    assert!(format!("{client:?}").contains(&disabled), "{client:?}");
}

/// The report names what is set and never returns a value.
#[test]
fn ambient_proxy_variables_are_reported_by_name_only() {
    let env = |name: &str| match name {
        "HTTPS_PROXY" => Some("http://user:secret@proxy.invalid:3128".to_owned()),
        "http_proxy" => Some("http://proxy.invalid".to_owned()),
        "ALL_PROXY" => Some(String::new()),
        _ => None,
    };
    assert_eq!(ambient_proxy_variables(&env), ["HTTPS_PROXY", "http_proxy"]);
    assert!(ambient_proxy_variables(&|_| None).is_empty());
}

/// The two boolean options the connector applies accept only `true` and
/// `false`. Any other value is refused naming the key, never read as
/// `false`: an `AllowHttp` the connector misread as `false` would turn a
/// plain-HTTP endpoint into a connect failure, and a misread `true` would
/// let it through.
#[test]
fn a_boolean_option_that_is_not_true_or_false_is_refused_by_name() {
    for key in [ClientConfigKey::AllowHttp, ClientConfigKey::Http1Only] {
        for value in ["yes", "1", "TRUE", ""] {
            let options = ClientOptions::default().with_config(key, value);
            let reason = client(&options, false).expect_err("a non-boolean flag must refuse");
            assert!(
                reason.contains(&format!("{key:?}")) && reason.contains("not a boolean"),
                "{key:?} = {value:?}: {reason}"
            );
        }
        for value in ["true", "false"] {
            let options = ClientOptions::default().with_config(key, value);
            assert!(
                client(&options, false).is_ok(),
                "{key:?} = {value:?}: {:?}",
                client(&options, false).err()
            );
        }
    }
}

/// A `Timeout` or `ConnectTimeout` the duration parser refuses refuses the
/// whole client, rather than leaving reqwest's default in place.
#[test]
fn an_unreadable_timeout_option_refuses_the_client() {
    for key in [ClientConfigKey::Timeout, ClientConfigKey::ConnectTimeout] {
        let options = ClientOptions::default().with_config(key, "ten seconds");
        let reason = client(&options, false).expect_err("an unreadable duration must refuse");
        assert!(
            reason.contains("is not a whole number"),
            "{key:?}: {reason}"
        );
    }
}

/// Without any platform certificate, valid options fail with a message that
/// says so, and an invalid option is still reported first. The test runs
/// itself again in a child process, because `SSL_CERT_FILE` chooses the
/// platform's certificates.
#[cfg(target_os = "linux")]
#[test]
fn missing_platform_certificates_are_reported_after_invalid_options() {
    const CHILD: &str = "GRANARY_TEST_WITHOUT_CERTIFICATES";
    if std::env::var_os(CHILD).is_none() {
        let name = "missing_platform_certificates_are_reported_after_invalid_options";
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("http_client::tests::{name}")])
            .env(CHILD, "1")
            .env("SSL_CERT_FILE", "/dev/null")
            .env_remove("SSL_CERT_DIR")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && text.contains("1 passed"),
            "{text}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let reason = |options: &ClientOptions| {
        client(options, false).expect_err("no platform certificate is available")
    };
    let valid = ClientOptions::default();
    let missing = reason(&valid);
    assert!(
        missing.ends_with("No CA certificates were loaded from the system"),
        "{missing}"
    );
    for (key, value, expected) in [
        (ClientConfigKey::Timeout, "ten seconds", "\"ten seconds\""),
        (
            ClientConfigKey::ConnectTimeout,
            "ten seconds",
            "\"ten seconds\"",
        ),
        (
            ClientConfigKey::PoolMaxIdlePerHost,
            "1.5",
            "PoolMaxIdlePerHost",
        ),
    ] {
        let invalid = reason(&valid.clone().with_config(key, value));
        assert!(invalid.contains(expected), "{key:?}: {invalid}");
    }
}

/// Both zero and a positive idle pool limit build a client.
#[test]
fn an_idle_pool_limit_accepts_whole_numbers() {
    let key = ClientConfigKey::PoolMaxIdlePerHost;
    for value in ["0", "7"] {
        let options = ClientOptions::default().with_config(key, value);
        client(&options, false).unwrap_or_else(|reason| panic!("{key:?} = {value:?}: {reason}"));
    }
}

/// Invalid idle pool limits fail with a diagnostic that names the setting.
#[test]
fn an_idle_pool_limit_refuses_invalid_values_by_name() {
    let key = ClientConfigKey::PoolMaxIdlePerHost;
    for value in ["1.5", "", "-1", "18446744073709551616"] {
        let options = ClientOptions::default().with_config(key, value);
        let reason = client(&options, false).expect_err("an invalid idle pool limit must refuse");
        assert_eq!(reason, format!("{key:?} is {value:?}, not a whole number"));
    }
}
