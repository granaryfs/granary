// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::time::Instant;

use super::metrics_fixture::{
    LISTEN, STOP_BOUND, TOKEN, assert_peer_held, assert_series, assert_signal_met_held_peers,
    hold_peer, provision, provision_listener, scrape,
};
use super::*;

const DIRECTORY: &str = "GRANARY_METRICS_CREDENTIALS_DIR";

const PATH: &str = "/series-path-543";
const VOLUME: &str = "series-unknown-volume";
const ID: &str = "series-request-543";
const HASH: &str = "cafed00dcafed00dcafed00dcafed00dcafed00dcafed00dcafed00dcafed00d";

#[test]
fn shipped_metrics_rejects_invalid_settings_before_opening_tls() -> io::Result<()> {
    use std::os::unix::ffi::OsStringExt as _;

    let dir = scratch_dir("metrics-invalid");
    let missing = dir.path().join("does-not-exist");
    for value in [
        "localhost:9843",
        "synthetic-listener-secret",
        "127.0.0.2:9843",
        "0.0.0.0:9843",
        "[::ffff:127.0.0.1]:9843",
        "[::1%1]:9843",
        "127.0.0.1:0",
    ]
    .map(std::ffi::OsString::from)
    .into_iter()
    .chain([std::ffi::OsString::from_vec(vec![0xff])])
    {
        let mut command = memory_server_command(&missing, &missing);
        command.env(LISTEN, &value);
        let stderr = startup_refusal(&mut command)?;
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        assert!(
            stderr.starts_with(&format!("startup failed: {LISTEN} is invalid")),
            "{stderr}"
        );
        assert!(
            stderr.ends_with("GRANARY_METRICS_LISTEN=on granary-server\n"),
            "{stderr}"
        );
        assert!(!stderr.contains("synthetic-listener-secret"));
        let retry = startup_refusal(command.env(LISTEN, "on"))?;
        assert!(
            retry.contains("must contain token, tls.crt, and tls.key"),
            "{retry}"
        );
    }
    for data in ["127.0.0.1:9843", "0.0.0.0:9843", "[::]:9843"] {
        let mut command = memory_server_command(&missing, &missing);
        command.env(LISTEN, "on").env("GRANARY_LISTEN", data);
        let stderr = startup_refusal(&mut command)?;
        assert_eq!(
            stderr.trim_end(),
            &format!(
                "startup failed: {LISTEN} at 127.0.0.1:9843 overlaps GRANARY_LISTEN={data:?}; set {LISTEN}=off in the service environment or run {LISTEN}=off granary-server"
            ),
        );
        let retry = startup_refusal(command.env(LISTEN, "off"))?;
        assert!(
            retry.starts_with("startup failed: GRANARY_TLS_CERT"),
            "{retry}"
        );
    }
    let mut command = memory_server_command(&missing, &missing);
    command.env(LISTEN, "on").env(DIRECTORY, "");
    let stderr = startup_refusal(&mut command)?;
    assert_eq!(
        stderr.trim_end(),
        "startup failed: GRANARY_METRICS_CREDENTIALS_DIR is empty; remove GRANARY_METRICS_CREDENTIALS_DIR from the service environment or run env -u GRANARY_METRICS_CREDENTIALS_DIR granary-server",
    );
    let retry = startup_refusal(command.env_remove(DIRECTORY))?;
    assert!(
        retry.contains("must contain token, tls.crt, and tls.key"),
        "{retry}"
    );
    for off in [None, Some(""), Some("off")] {
        let mut command = memory_server_command(&missing, &missing);
        command.env(DIRECTORY, "");
        if let Some(off) = off {
            command.env(LISTEN, off);
        }
        let stderr = startup_refusal(&mut command)?;
        assert!(
            stderr.starts_with("startup failed: GRANARY_TLS_CERT"),
            "{stderr}"
        );
    }
    Ok(())
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "protected filesystem verification requires Linux"
)]
fn shipped_metrics_reports_credential_path_and_reason() -> io::Result<()> {
    let dir = scratch_dir("metrics-preflight");
    let path = dir.path().join("custom metrics's directory");
    let (chain, data_key) = mint_into(dir.path());
    let mut command = memory_server_command(&chain, &data_key);
    command.env(LISTEN, "on").env(DIRECTORY, &path);
    let stderr = startup_refusal(&mut command)?;
    assert!(
        stderr.contains(&format!(
            "{path:?} is missing and {path:?} must contain token, tls.crt, and tls.key"
        )),
        "{stderr}"
    );
    assert!(stderr.ends_with("GRANARY_METRICS_LISTEN=off granary-server\n"));
    let server = spawn_ready_server(command.env(LISTEN, "off"), READY_BOUND)?;
    assert_sigterm_drained(server.child, &server.log)?;
    command.env(LISTEN, "on");
    let cert = provision(&path)?;
    let token = path.join("token");
    std::fs::remove_file(&token)?;
    for (bytes, mode, reason) in [
        (None, 0o600, "is missing"),
        (
            Some(TOKEN.to_owned()),
            0o644,
            "has permissions that grant group or other access",
        ),
        (Some("a".repeat(66)), 0o600, "is too large"),
        (
            Some("a".repeat(63)),
            0o600,
            "must contain 64 lowercase hexadecimal digits",
        ),
    ] {
        if let Some(bytes) = bytes {
            std::fs::write(&token, bytes)?;
            std::fs::set_permissions(&token, std::fs::Permissions::from_mode(mode))?;
        }
        assert_inspection_refusal(&mut command, &token, reason)?;
    }
    std::fs::write(&token, TOKEN)?;
    command.env(LISTEN, "[::1]:9843");
    assert_inspection_refusal(&mut command, &cert, "lacks an IP SAN for ::1")?;
    command.env(LISTEN, "on");
    check_file_refusals(&mut command, &token, &cert)
}

/// Exercises credential refusals against real directory entries.
#[expect(clippy::unwrap_used, reason = "the fixture certificate has a parent")]
fn check_file_refusals(command: &mut Command, token: &Path, cert: &Path) -> io::Result<()> {
    let moved = token.with_file_name("token-copy");
    std::fs::rename(token, &moved)?;
    std::os::unix::fs::symlink(&moved, token)?;
    assert_inspection_refusal(command, token, "is a symbolic link")?;
    std::fs::remove_file(token)?;
    std::fs::hard_link(&moved, token)?;
    assert_inspection_refusal(command, token, "has more than one hard link")?;
    std::fs::remove_file(moved)?;

    let key = cert.with_file_name("tls.key");
    let key_bytes = std::fs::read(&key)?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644))?;
    assert_inspection_refusal(
        command,
        &key,
        "has permissions that grant group or other access",
    )?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    let crt_bytes = std::fs::read(cert)?;
    for (file, original, reason) in [
        (
            cert,
            crt_bytes.as_slice(),
            "contains an invalid TLS certificate chain",
        ),
        (
            key.as_path(),
            key_bytes.as_slice(),
            "contains an invalid TLS private key",
        ),
    ] {
        std::fs::remove_file(file)?;
        assert_inspection_refusal(command, file, "is missing")?;
        std::fs::write(file, vec![b'x'; 65_537])?;
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600))?;
        assert_inspection_refusal(command, file, "is too large")?;
        std::fs::write(file, b"invalid PEM")?;
        assert_inspection_refusal(command, file, reason)?;
        std::fs::write(file, original)?;
    }
    let other = scratch_dir("metrics-mismatch");
    let (_, other_key) = mint_into(other.path());
    std::fs::write(&key, std::fs::read(other_key)?)?;
    assert_inspection_refusal(command, &key, "does not match the certificate in tls.crt")?;
    let ancestor = cert.parent().unwrap();
    let nested = ancestor.join("nested");
    provision(&nested)?;
    std::fs::set_permissions(ancestor, std::fs::Permissions::from_mode(0o777))?;
    command.env(DIRECTORY, nested);
    assert_inspection_refusal(command, ancestor, "failed the directory protection check")
}

/// Checks that the printed inspection exits successfully and prints only metadata.
#[track_caller]
#[expect(
    clippy::unwrap_used,
    reason = "the fixture paths are absolute and Unicode"
)]
#[expect(
    clippy::unnecessary_debug_formatting,
    reason = "the diagnostic escapes path bytes"
)]
fn assert_inspection_refusal(command: &mut Command, path: &Path, reason: &str) -> io::Result<()> {
    let stderr = startup_refusal(command)?;
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(
        stderr.starts_with(&format!(
            "startup failed: metrics credential path {path:?} {reason}"
        )),
        "{stderr}"
    );
    let (flag, inspected) = if reason == "is missing" {
        ("-la", path.parent().unwrap())
    } else {
        ("-ld", path)
    };
    super::inspection::assert_inspects(&stderr, inspected, flag, TOKEN)?;
    Ok(())
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "protected filesystem verification requires Linux"
)]
fn shipped_metrics_refuses_an_occupied_port() -> io::Result<()> {
    let occupied = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = occupied.local_addr()?;
    let dir = scratch_dir("metrics-occupied");
    let (chain, key) = mint_into(dir.path());
    provision(&dir.path().join("metrics"))?;
    let mut command = memory_server_command(&chain, &key);
    command.env(LISTEN, addr.to_string());
    let stderr = startup_refusal(&mut command)?;
    assert!(
        stderr.starts_with(&format!(
            "startup failed: metrics at {addr} could not start (metrics listener bind:"
        )),
        "{stderr}"
    );
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(stderr.ends_with("GRANARY_METRICS_LISTEN=off granary-server\n"));
    let retry = spawn_ready_server(command.env(LISTEN, "off"), READY_BOUND)?;
    assert_sigterm_drained(retry.child, &retry.log)?;
    Ok(())
}

#[tokio::test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "protected filesystem verification requires Linux"
)]
async fn shipped_metrics_isolates_scrapes_and_stops_with_a_tls_peer_open() -> io::Result<()> {
    let dir = scratch_dir("metrics-isolation");
    let (chain, key) = mint_into(dir.path());
    let off = spawn_ready_server(&mut memory_server_command(&chain, &key), READY_BOUND)?;
    assert!(!captured(&off.log).contains("metrics"));
    #[cfg(target_os = "linux")]
    {
        let pid = off.child.0.id();
        assert!(listener::owns_listener(pid, Some(off.addr.port()))?);
        assert!(!listener::owns_listener(pid, Some(9843))?);
    }
    assert_sigterm_drained(off.child, &off.log)?;
    let (addr, cert) = provision_listener(&dir.path().join("metrics"))?;
    let server = spawn_ready_server(
        memory_server_command(&chain, &key).env(LISTEN, addr.to_string()),
        READY_BOUND,
    )?;
    let base = |path: &str, host| format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (path, bearer, status) in [
        ("/metrics", None, "401"),
        ("/metrics", Some("bad"), "401"),
        ("/volume/test/max-seq", Some(TOKEN), "404"),
    ] {
        let mut req = base(path, addr);
        if let Some(bearer) = bearer {
            use std::fmt::Write as _;
            write!(req, "Authorization: Bearer {bearer}\r\n").unwrap();
        }
        req.push_str("\r\n");
        let response = tls_request_head(addr, &cert, req.as_bytes()).await?;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{response}"
        );
    }
    for path in [
        "/metrics",
        PATH,
        &format!("/volume/{VOLUME}/max-seq"),
        &format!("/volume/{VOLUME}/meta/blake3:{HASH}"),
    ] {
        let request = format!(
            "{}Granary-Request-Id: {ID}\r\n\r\n",
            base(path, server.addr)
        );
        let response = tls_request_head(server.addr, &chain, request.as_bytes()).await?;
        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    }
    let body = scrape(addr, &cert, READY_BOUND).await?;
    assert!(body.lines().any(|line| line
        == "granary_server_storage_calls_total{operation=\"max_seq\",result=\"missing\"} 1"));
    assert_series(
        &body,
        granary_server::metrics::MetricsMode::Standalone,
        &[PATH, VOLUME, ID, HASH],
    );
    assert_full_exporter_allows_data_and_shutdown(server, addr, &chain, &cert).await
}

/// Holds all exporter slots through both data responses and up to SIGTERM.
#[expect(
    clippy::disallowed_methods,
    reason = "the exporter process counts the peers' lifetime in real time"
)]
async fn assert_full_exporter_allows_data_and_shutdown(
    server: ReadyServer,
    addr: SocketAddr,
    chain: &Path,
    cert: &Path,
) -> io::Result<()> {
    let opened = Instant::now();
    let mut open = Vec::new();
    for _ in 0..4 {
        open.push(hold_peer(addr, cert).await?);
    }
    let data_request = max_seq_request();
    assert!(
        tls_request_head(server.addr, chain, &data_request)
            .await?
            .starts_with("HTTP/1.1 404")
    );
    for peer in &mut open {
        assert_peer_held(peer);
    }
    h2_sentinel(server.addr, chain).await;
    let mut child = server.child;
    for peer in &mut open {
        assert_peer_held(peer);
    }
    signal::send(&child.0, "TERM")?;
    assert_signal_met_held_peers(opened);
    assert_eq!(
        signal::require_exit(&mut child, STOP_BOUND, || captured(&server.log)).code(),
        Some(granary_server::EXIT_DRAINED),
        "{}",
        captured(&server.log),
    );
    Ok(())
}

/// Exercises ordinary HTTP/2 while the separate HTTPS exporter is full.
#[expect(
    clippy::unwrap_used,
    reason = "an unsuccessful sentinel fails the test"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "the shipped peer drives the real HTTP/2 connection alongside the request"
)]
async fn h2_sentinel(addr: SocketAddr, chain: &Path) {
    tokio::time::timeout(READY_BOUND, async {
        let connector = tls::connector(chain, granary_net::alpn::ALPN_H2);
        let stream = tls::connect(addr, &connector).await.unwrap();
        let (requests, connection) = h2::client::handshake(stream).await.unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(connection);
        let request = hyper::Request::get(format!(
            "https://{addr}/volume/series-unknown-volume/max-seq"
        ))
        .body(())
        .unwrap();
        let (reply, _) = requests
            .ready()
            .await
            .unwrap()
            .send_request(request, true)
            .unwrap();
        assert_eq!(reply.await.unwrap().status(), 404);
    })
    .await
    .unwrap();
}
