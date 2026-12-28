// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Exercise shield startup and exact encoded frame reads through the shipped binary.

use std::convert::Infallible;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStringExt as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use granary_server::EXIT_DRAINED;
use granary_server::config::shield::{
    ENV_SHIELD, ENV_SHIELD_CEILING_BYTES, ENV_SHIELD_DELIVERY_PIN_CAP_BYTES,
    ENV_SHIELD_EXPECT_ROOT, ENV_SHIELD_MAX_WORK, ENV_SHIELD_PUBLISHER_KEYS,
    ENV_SHIELD_RETAIN_BYTES, ENV_SHIELD_SEQ, ENV_SHIELD_VOLUME,
};
use granary_store::crypto::TrustedKeys;
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode, header};
use hyper_util::rt::TokioIo;
use object_store::ObjectStoreExt as _;
use object_store::memory::InMemory;
use tokio::sync::oneshot;

use super::*;

#[path = "../fixtures/authority_config.rs"]
mod authority;
#[path = "../fixtures/publisher_key.rs"]
mod publisher_key;
#[path = "../fixtures/shield_release.rs"]
mod release;
mod response_lifetime;
#[path = "../fixtures/s3.rs"]
mod s3;

#[path = "../fixtures/shield_config.rs"]
mod shield_config;
use shield_config::{REQUIRED_SHIELD_PARAMETERS, shield_env};

/// Samples shield counters from a real frame read with periodic logging still idle.
#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "protected filesystem verification requires Linux"
)]
fn shipped_metrics_samples_a_shield_frame_read() -> Result<(), Box<dyn std::error::Error>> {
    use super::metrics_fixture::{LISTEN, assert_series, provision_listener, scrape};
    let fixture = ShippedShield::new("metrics-shield", None)?;
    let (address, cert) = provision_listener(&fixture.key.with_file_name("metrics"))?;
    for ceiling in [64 * 1024 * 1024, 128 * 1024 * 1024] {
        let server = spawn_ready_server(
            fixture
                .command()
                .env(LISTEN, address.to_string())
                .env(ENV_SHIELD_CEILING_BYTES, ceiling.to_string()),
            READY_BOUND,
        )?;
        let (path, range) = fixture.frame_target();
        fixture.runtime.block_on(assert_frame_response(
            server.addr,
            &fixture.chain,
            &path,
            &range,
            &fixture.frame.bytes,
        ))?;
        let text = fixture
            .runtime
            .block_on(scrape(address, &cert, READY_BOUND))?;
        assert!(
            text.contains("granary_server_shield_requests_total 1\n"),
            "{text}"
        );
        assert_series(
            &text,
            granary_server::metrics::MetricsMode::Shield {
                ceiling,
                retain: 0,
                delivery_pin: 0,
            },
            &[
                release::VOLUME,
                &path,
                &fixture.frame.bin.digest_hex(),
                FRAME_REQUEST_ID,
            ],
        );
        assert_sigterm_drained(server.child, &server.log)?;
    }
    Ok(())
}

#[test]
fn shipped_shield_refuses_invalid_mode_before_binding() -> std::io::Result<()> {
    let dir = scratch_dir("shipped-store-config-shield-refusal");
    let (chain, key) = mint_into(dir.path());
    for mode in ["length-only", ""] {
        assert_startup_refusal(
            memory_server_command(&chain, &key)
                .env("GRANARY_LISTEN", "127.0.0.1:65536")
                .env(ENV_SHIELD, mode),
            "startup failed: GRANARY_SHIELD: expected `collapse` or `retain`",
        )?;
    }
    Ok(())
}

#[test]
fn shipped_shield_refuses_memory_store() -> std::io::Result<()> {
    assert_startup_refusal(
        shield_refusal_command().env(ENV_STORE, STORE_MEMORY),
        "startup failed: GRANARY_SHIELD: requires GRANARY_STORE=s3:",
    )
}

#[test]
fn shipped_shield_refuses_a_missing_parameter() -> std::io::Result<()> {
    for name in REQUIRED_SHIELD_PARAMETERS {
        assert_startup_refusal(
            shield_refusal_command().env_remove(name),
            &format!("startup failed: {name} is required with GRANARY_SHIELD"),
        )?;
    }
    Ok(())
}

#[test]
fn shipped_shield_refuses_a_parameter_without_mode() -> std::io::Result<()> {
    let invalid_pem = Path::new("/");
    for name in REQUIRED_SHIELD_PARAMETERS
        .into_iter()
        .chain([ENV_SHIELD_RETAIN_BYTES, ENV_SHIELD_DELIVERY_PIN_CAP_BYTES])
    {
        assert_startup_refusal(
            memory_server_command(invalid_pem, invalid_pem).env(name, ""),
            &format!("startup failed: {name} is set without GRANARY_SHIELD"),
        )?;
    }
    Ok(())
}

#[test]
fn shipped_shield_refuses_invalid_volume_and_limits() -> std::io::Result<()> {
    for (name, value, reason) in [
        (
            ENV_SHIELD_VOLUME,
            "../other",
            "volume name byte 0x2e (DNS-1123: [a-z0-9-])",
        ),
        (
            ENV_SHIELD_SEQ,
            "18446744073709551615",
            "sequence 18446744073709551615 is reserved",
        ),
        (
            ENV_SHIELD_MAX_WORK,
            "18446744073709551615",
            "a bounded work budget must be less than 18446744073709551615",
        ),
    ] {
        assert_startup_refusal(
            shield_refusal_command().env(name, value),
            &format!("startup failed: {name}: {reason}"),
        )?;
    }
    for (mode, name) in [
        ("collapse", ENV_SHIELD_SEQ),
        ("collapse", ENV_SHIELD_CEILING_BYTES),
        ("collapse", ENV_SHIELD_MAX_WORK),
        ("retain", ENV_SHIELD_RETAIN_BYTES),
        ("collapse", ENV_SHIELD_DELIVERY_PIN_CAP_BYTES),
    ] {
        let expected =
            format!("startup failed: {name}: expected a positive decimal integer that fits in u64");
        for value in ["", "0", "+1", "-1", " 1", "0x1", "18446744073709551616"] {
            assert_startup_refusal(
                shield_refusal_command()
                    .env(ENV_SHIELD, mode)
                    .env(name, value),
                &expected,
            )?;
        }
    }
    Ok(())
}

#[test]
fn shipped_shield_refuses_non_utf8_settings() -> std::io::Result<()> {
    let invalid = OsString::from_vec(b"bad-value\xff".to_vec());
    for (mode, name) in [
        ("collapse", ENV_SHIELD),
        ("collapse", ENV_SHIELD_VOLUME),
        ("collapse", ENV_SHIELD_SEQ),
        ("collapse", ENV_SHIELD_PUBLISHER_KEYS),
        ("collapse", ENV_SHIELD_EXPECT_ROOT),
        ("collapse", ENV_SHIELD_CEILING_BYTES),
        ("collapse", ENV_SHIELD_MAX_WORK),
        ("retain", ENV_SHIELD_RETAIN_BYTES),
        ("collapse", ENV_SHIELD_DELIVERY_PIN_CAP_BYTES),
    ] {
        assert_startup_refusal(
            shield_refusal_command()
                .env(ENV_SHIELD, mode)
                .env(name, &invalid),
            &format!("startup failed: {name} is not valid UTF-8"),
        )?;
    }
    Ok(())
}

#[test]
fn shipped_shield_refuses_invalid_publisher_key_sets() -> std::io::Result<()> {
    let publisher = release::publisher_key();
    for (value, reason) in [
        (String::new(), "a trusted key set needs at least one key"),
        (
            publisher_key::repeated_publisher_key(0),
            "the all-zero public key is not a trusted key: it is a valid \
             order-4 curve point, so an all-zero signature verifies under \
             it for about one root in four",
        ),
        (
            format!("{publisher},{publisher}"),
            "publisher keys must be distinct",
        ),
        (
            (1..=9)
                .map(publisher_key::repeated_publisher_key)
                .collect::<Vec<_>>()
                .join(","),
            "at most 8 keys are allowed",
        ),
    ] {
        assert_startup_refusal(
            shield_refusal_command().env(ENV_SHIELD_PUBLISHER_KEYS, value),
            &format!("startup failed: {ENV_SHIELD_PUBLISHER_KEYS}: {reason}"),
        )?;
    }
    Ok(())
}

#[test]
fn shipped_shield_refuses_retention_in_collapse_mode() -> std::io::Result<()> {
    assert_startup_refusal(
        shield_refusal_command().env(ENV_SHIELD_RETAIN_BYTES, "1"),
        "startup failed: GRANARY_SHIELD_RETAIN_BYTES requires GRANARY_SHIELD=retain",
    )
}

#[test]
fn shipped_shield_refuses_retain_mode_without_retention_bytes() -> std::io::Result<()> {
    assert_startup_refusal(
        shield_refusal_command().env(ENV_SHIELD, "retain"),
        "startup failed: GRANARY_SHIELD_RETAIN_BYTES is required with GRANARY_SHIELD",
    )
}

#[test]
fn shipped_shield_refuses_retention_above_the_ceiling() -> std::io::Result<()> {
    assert_startup_refusal(
        shield_refusal_command()
            .env(ENV_SHIELD, "retain")
            .env(ENV_SHIELD_CEILING_BYTES, "1024")
            .env(ENV_SHIELD_RETAIN_BYTES, "1025"),
        "startup failed: GRANARY_SHIELD_RETAIN_BYTES must be at most GRANARY_SHIELD_CEILING_BYTES",
    )
}

#[test]
fn shipped_shield_refuses_a_malformed_publisher_key() -> std::io::Result<()> {
    assert_startup_refusal(
        shield_refusal_command().env(ENV_SHIELD_PUBLISHER_KEYS, "ed25519:abc"),
        "startup failed: GRANARY_SHIELD_PUBLISHER_KEYS: a root signing key body is 64 hex digits, got 3",
    )
}

#[test]
fn shipped_shield_refuses_a_malformed_expected_root() -> std::io::Result<()> {
    assert_startup_refusal(
        shield_refusal_command().env(ENV_SHIELD_EXPECT_ROOT, "blake3:abc"),
        "startup failed: GRANARY_SHIELD_EXPECT_ROOT: wrong length",
    )
}

#[test]
fn shipped_shield_refuses_authority_mode() -> std::io::Result<()> {
    assert_startup_refusal(
        shield_refusal_command().envs(authority::SETTINGS),
        "startup failed: GRANARY_SHIELD: incompatible with GRANARY_AUTHORITY",
    )
}

#[test]
fn shipped_shield_refuses_writable_serving() -> std::io::Result<()> {
    assert_startup_refusal(
        shield_refusal_command().env("GRANARY_ALLOW_UNAUTHENTICATED_WRITES", "true"),
        "startup failed: GRANARY_SHIELD: incompatible with \
         GRANARY_ALLOW_UNAUTHENTICATED_WRITES=true",
    )
}

fn shield_refusal_command() -> Command {
    // Stop at TLS loading if shield configuration is accepted.
    let invalid_pem = Path::new("/");
    shield_server_command(
        invalid_pem,
        invalid_pem,
        SocketAddr::from(([127, 0, 0, 1], 9)),
        GrainId::of(b"root"),
    )
}

#[test]
fn shipped_shield_refuses_invalid_wire_snapshot_before_origin_setup() -> std::io::Result<()> {
    let dir = scratch_dir("shipped-store-config-shield-wire");
    let (chain, key) = mint_into(dir.path());
    assert_startup_refusal(
        shield_server_command(
            &chain,
            &key,
            SocketAddr::from(([127, 0, 0, 1], 9)),
            GrainId::of(b"root"),
        )
        // Origin construction would refuse this endpoint before it could do I/O.
        .env(ENV_STORE_ENDPOINT, "invalid")
        .env("GRANARY_WIRE_RUN_ID", "shield-test"),
        "startup failed: GRANARY_WIRE_SNAPSHOT (unset), GRANARY_WIRE_RUN_ID (set) and \
         GRANARY_WIRE_ROLE (unset) must be set together or not at all",
    )
}

#[test]
fn shipped_read_only_s3_reaches_readiness_without_probing_the_origin()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = scratch_dir("shipped-store-config-shield-default");
    let (chain, key) = mint_into(dir.path());
    let origin = TcpListener::bind("127.0.0.1:0")?;
    origin.set_nonblocking(true)?;
    let ReadyServer { child, log, .. } = spawn_ready_server(
        &mut s3_server_command(&chain, &key, origin.local_addr()?),
        READY_BOUND,
    )?;

    assert_sigterm_drained(child, &log)?;
    // The origin leaves connections queued until the server has exited.
    assert_eq!(
        origin.accept().map(|_| ()).map_err(|error| error.kind()),
        Err(ErrorKind::WouldBlock),
        "read-only startup contacted the origin"
    );
    Ok(())
}

#[test]
fn shipped_shield_exits_on_sigterm_during_verification() -> Result<(), Box<dyn std::error::Error>> {
    let dir = scratch_dir("shipped-store-config-shield-shutdown");
    let (chain, key) = mint_into(dir.path());
    let snapshot = dir.path().join("wire-snapshot.json");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let mut tasks = tokio::task::JoinSet::new();
    let (started, first_read) = mpsc::sync_channel(1);
    let endpoint = runtime.block_on(start_origin(
        &mut tasks,
        hyper::service::service_fn(move |request: Request<Incoming>| {
            let _ = started.try_send((request.method().clone(), request.uri().path().to_owned()));
            std::future::pending::<Result<Response<Full<Bytes>>, Infallible>>()
        }),
    ))?;
    let reserved = TcpListener::bind("127.0.0.1:0")?;
    let listen = reserved.local_addr()?;
    let mut child = process::ChildGuard(
        request_server_snapshot(
            &mut shield_server_command(&chain, &key, endpoint, GrainId::of(b"root")),
            &snapshot,
            "shield-verification-cancellation",
        )
        .env("GRANARY_LISTEN", listen.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?,
    );
    let (method, path) = first_read.recv_timeout(READY_BOUND)?;
    assert_eq!(method, Method::GET);
    let seq = granary_core::rootstore::format_hint_body(1);
    assert_eq!(path, format!("/granary/root/{}/{seq}", release::VOLUME));

    require_running_before_signal(&mut child)?;
    assert!(send_signal(child.0.id(), "TERM")?.success());
    let status = child
        .wait_within(Duration::from_secs(3))?
        .ok_or("SIGTERM did not stop shield startup within three seconds")?;
    let mut stderr = String::new();
    child
        .0
        .stderr
        .take()
        .ok_or("missing child stderr")?
        .read_to_string(&mut stderr)?;
    assert_eq!(status.code(), Some(EXIT_DRAINED), "{stderr}");
    assert!(
        !snapshot.try_exists()?,
        "canceled verification wrote a wire snapshot\n{stderr}"
    );
    assert!(!stderr.contains(READY_KEY), "{stderr}");
    // An attempt to bind before cancellation would fail while we own the port.
    drop(reserved);
    Ok(())
}

#[test]
fn shipped_shield_shutdown_at_readiness_writes_wire_snapshot()
-> Result<(), Box<dyn std::error::Error>> {
    let run_id = "shielded-readiness-drain";
    let (fixture, server, snapshot) = spawn_shield_with_snapshot(run_id)?;
    let log = server.log.clone();
    assert_snapshot_after_sigterm(server, &snapshot, run_id, Duration::ZERO, 0)?;
    fixture.assert_verified_manifest_read(&log);
    Ok(())
}

#[test]
fn shipped_shield_shutdown_after_settling_writes_wire_snapshot()
-> Result<(), Box<dyn std::error::Error>> {
    let run_id = "shielded-settled-drain";
    let (fixture, server, snapshot) = spawn_shield_with_snapshot(run_id)?;
    fixture.assert_verified_manifest_read(&server.log);
    let (path, range) = fixture.frame_target();
    fixture.runtime.block_on(assert_frame_response(
        server.addr,
        &fixture.chain,
        &path,
        &range,
        &fixture.frame.bytes,
    ))?;
    assert_eq!(fixture.ranges(), [fixture.manifest_range.as_str(), &range]);
    assert_snapshot_after_sigterm(
        server,
        &snapshot,
        run_id,
        SIGNAL_SETTLE,
        u64::try_from(fixture.frame.bytes.len())?,
    )?;
    Ok(())
}

fn spawn_shield_with_snapshot(
    run_id: &str,
) -> Result<(ShippedShield, ReadyServer, PathBuf), Box<dyn std::error::Error>> {
    let fixture = ShippedShield::new(run_id, None)?;
    let snapshot = fixture.chain.with_file_name("wire-snapshot.json");
    let server = spawn_ready_server(
        request_server_snapshot(&mut fixture.command(), &snapshot, run_id),
        READY_BOUND,
    )?;
    Ok((fixture, server, snapshot))
}

fn shield_server_command(chain: &Path, key: &Path, endpoint: SocketAddr, root: GrainId) -> Command {
    let mut command = s3_server_command(chain, key, endpoint);
    command.envs(shield_env("collapse", root, 1_048_576));
    command
}

#[test]
fn shipped_shield_refuses_release_verification_failures() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = ShippedShield::new("shipped-store-config-shield-verification", None)?;
    let verified_root = fixture.root;

    let expected_root = GrainId::of(b"a different release root");
    assert_ne!(expected_root, verified_root);
    assert_startup_refusal(
        fixture
            .command()
            .env(ENV_SHIELD_EXPECT_ROOT, expected_root.to_string()),
        &format!(
            "startup failed: GRANARY_SHIELD_EXPECT_ROOT: expected {expected_root}, verified {verified_root}"
        ),
    )?;
    for (name, value, seq, reason) in [
        (ENV_SHIELD_SEQ, "2".to_owned(), 2, "missing release root"),
        (
            ENV_SHIELD_MAX_WORK,
            "1".to_owned(),
            1,
            "verification work exhausted",
        ),
        (
            ENV_SHIELD_PUBLISHER_KEYS,
            publisher_key::repeated_publisher_key(9),
            1,
            "release root: root carries no signature from a trusted key",
        ),
    ] {
        assert_startup_refusal(
            fixture.command().env(name, value),
            &format!(
                "startup failed: GRANARY_SHIELD: release {}/{seq}: {reason}",
                release::VOLUME
            ),
        )?;
    }
    Ok(())
}

#[test]
fn shipped_shield_reports_manifest_read_failure_before_binding()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ShippedShield::new(
        "shipped-shield-verification-before-bind",
        Some(OriginFault::MissingManifestBin),
    )?;
    let reserved = TcpListener::bind("127.0.0.1:0")?;
    assert_startup_refusal(
        fixture
            .command()
            .env("GRANARY_LISTEN", reserved.local_addr()?.to_string()),
        &format!(
            "startup failed: GRANARY_SHIELD: release {}/1: manifest bin {}: store not-found",
            release::VOLUME,
            fixture.frame.bin
        ),
    )?;
    assert_eq!(fixture.ranges(), [fixture.manifest_range.as_str()]);
    Ok(())
}

#[test]
fn shipped_shield_bounds_an_oversized_startup_error() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ShippedShield::new(
        "shipped-shield-oversized-startup-error",
        Some(OriginFault::OversizedManifestError),
    )?;
    let stderr = startup_refusal(&mut fixture.command())?;
    let prefix = format!(
        "startup failed: GRANARY_SHIELD: release {}/1: manifest bin {}: store backend:",
        release::VOLUME,
        fixture.frame.bin,
    );
    let reason = stderr
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("expected {prefix:?}, got:\n{stderr}"));
    assert!(
        reason.contains("S3 error response body exceeds 8192 bytes"),
        "{reason}"
    );
    assert!(reason.len() < 1024, "{reason}");
    assert_eq!(fixture.ranges(), [fixture.manifest_range.as_str()]);
    Ok(())
}

#[test]
fn shipped_shield_retains_an_exact_frame_after_one_origin_read()
-> Result<(), Box<dyn std::error::Error>> {
    const RETAIN_BYTES: u64 = 524_288;
    let fixture = ShippedShield::new("shipped-shield-retain", None)?;
    let ReadyServer {
        child, addr, log, ..
    } = spawn_ready_server(
        fixture
            .command()
            .env(ENV_SHIELD, "retain")
            .env(ENV_SHIELD_RETAIN_BYTES, RETAIN_BYTES.to_string()),
        READY_BOUND,
    )?;
    let frame = &fixture.frame;
    let chain = &fixture.chain;
    let (path, range) = fixture.frame_target();
    assert!(frame.len > 1);
    let partial_range = range_header(frame.offset, 1);
    let prefix = frame.bytes.get(..1).ok_or("empty encoded frame")?;
    fixture.assert_verified_manifest_read(&log);
    assert_retain_startup_log(&captured(&log), fixture.root, RETAIN_BYTES);
    fixture.runtime.block_on(async {
        for requests in 1..=3 {
            assert_frame_response(addr, chain, &path, &range, &frame.bytes).await?;
            if requests == 2 {
                await_stats(&log, requests, 0, frame.len).await?;
            }
        }
        for _ in 0..2 {
            assert_frame_response(addr, chain, &path, &partial_range, prefix).await?;
        }
        await_stats(&log, 3, 2, frame.len).await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(
        fixture.ranges(),
        [
            fixture.manifest_range.as_str(),
            &range,
            &partial_range,
            &partial_range
        ],
        "the retained frame costs one origin read and each partial frame bypasses retention"
    );
    assert_sigterm_drained(child, &log)?;
    Ok(())
}

#[track_caller]
fn assert_retain_startup_log(log: &str, root: GrainId, retain_bytes: u64) {
    let events: Vec<_> = log
        .lines()
        .take_while(|line| listening_address(line).is_none())
        .filter(|line| line.contains(r#""message":"origin shield enabled""#))
        .collect();
    let [event] = events.as_slice() else {
        panic!("expected one shield startup event before readiness\n{log}");
    };
    let keys = TrustedKeys::new([*release::signer().public_key()])
        .unwrap_or_else(|error| panic!("{error}"));
    for field in [
        r#""level":"INFO""#,
        r#""mode":"Retain""#,
        &format!(r#""volume":"{}""#, release::VOLUME),
        r#""seq":1"#,
        &format!(r#""expected_root":"{root}""#),
        &format!(r#""publisher_keys":"{keys:?}""#),
        r#""ceiling_bytes":1048576"#,
        &format!(r#""retain_bytes":{retain_bytes}"#),
        r#""delivery_pin_cap_bytes":0"#,
        r#""max_work":100"#,
        r#""max_extent_bytes":8421385"#,
        r#""max_fills":64"#,
        r#""max_waiters_per_fill":64"#,
        r#""retain_max_entries":4096"#,
        r#""verification_retries":0"#,
        r#""startup_timeout_seconds":30"#,
    ] {
        assert!(
            has_log_field(event, field),
            "shield startup event is missing {field}\n{event}"
        );
    }
}

fn has_log_field(line: &str, field: &str) -> bool {
    line.contains(&format!("{field},")) || line.contains(&format!("{field}}}"))
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the TLS requests run while the test waits for the shield to report a waiter"
)]
fn shipped_shield_collapses_overlapping_exact_frames_without_retaining_them()
-> Result<(), Box<dyn std::error::Error>> {
    let (release, hold) = oneshot::channel();
    let fixture = ShippedShield::new(
        "shipped-shield-collapse",
        Some(OriginFault::HoldFirstExactRead(hold)),
    )?;
    let ReadyServer {
        child, addr, log, ..
    } = spawn_ready_server(&mut fixture.command(), READY_BOUND)?;
    let frame = &fixture.frame;
    let (path, range) = fixture.frame_target();
    let overlap = [fixture.manifest_range.as_str(), range.as_str()];
    let read = || assert_frame_response(addr, &fixture.chain, &path, &range, &frame.bytes);
    fixture.runtime.block_on(async {
        let mut requests = tokio::task::JoinSet::new();
        for _ in 0..2 {
            let (chain, path, range, bytes) = (
                fixture.chain.clone(),
                path.clone(),
                range.clone(),
                frame.bytes.clone(),
            );
            requests.spawn(async move {
                assert_frame_response(addr, &chain, &path, &range, &bytes)
                    .await
                    .map_err(|error| error.to_string())
            });
        }
        await_stats_line(&log, |line| {
            line.contains("\"active_waiters\":1,") && line.contains("\"origin_reads\":1,")
        })
        .await?;
        assert_eq!(fixture.ranges(), overlap);
        release
            .send(())
            .map_err(|()| "the origin lost its held response")?;
        while let Some(result) = requests.join_next().await {
            result??;
        }
        assert_eq!(fixture.ranges(), overlap);
        await_stats_line(&log, |line| {
            line.contains("\"collapsed\":1,") && line.contains("\"active_waiters\":0,")
        })
        .await?;
        read().await
    })?;
    assert_eq!(
        fixture.ranges(),
        [
            fixture.manifest_range.as_str(),
            range.as_str(),
            range.as_str()
        ]
    );
    assert_sigterm_drained(child, &log)?;
    Ok(())
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "time the shipped TLS request on the host while waiting for the shield report"
)]
fn shipped_shield_answers_503_at_dispatch_deadline_on_a_stalled_frame()
-> Result<(), Box<dyn std::error::Error>> {
    let (_release, hold) = oneshot::channel();
    let fixture = ShippedShield::new(
        "shipped-shield-dispatch-deadline",
        Some(OriginFault::HoldFirstExactRead(hold)),
    )?;
    let ReadyServer {
        child, addr, log, ..
    } = spawn_ready_server(&mut fixture.command(), READY_BOUND)?;
    fixture.assert_verified_manifest_read(&log);
    let (path, range) = fixture.frame_target();
    // Allow for TLS setup and scheduling while staying below the origin client's timeout.
    let slack = Duration::from_secs(5);
    let lower = STORE_DISPATCH_DEADLINE
        .checked_sub(slack)
        .ok_or("dispatch deadline is shorter than the test's timing slack")?;
    let bound = STORE_DISPATCH_DEADLINE + slack;
    let (response, elapsed) = fixture.runtime.block_on(async {
        let mut requests = tokio::task::JoinSet::new();
        let chain = fixture.chain.clone();
        let request = frame_request(&path, &range);
        let started = Instant::now();
        requests.spawn(async move {
            let response = tokio::time::timeout(
                bound,
                probe(addr, &chain, "shielded frame GET", request.as_bytes()),
            )
            .await;
            (response, started.elapsed())
        });
        await_stats_line(&log, |line| line.contains("\"active_fills\":1,")).await?;
        let result = requests
            .join_next()
            .await
            .ok_or("missing frame GET task")??;
        Ok::<_, Box<dyn std::error::Error>>(result)
    })?;
    let response = response
        .unwrap_or_else(|_| {
            panic!(
                "shielded frame GET did not answer within {bound:?}\n{}",
                captured(&log)
            )
        })
        .unwrap_or_else(|reason| panic!("{reason}\n{}", captured(&log)));
    assert_eq!(fixture.ranges(), [fixture.manifest_range.as_str(), &range]);
    assert!(response.starts_with("HTTP/1.1 503 "), "{response}");
    assert!(
        response
            .lines()
            .any(|line| line.eq_ignore_ascii_case("granary-error: unavailable")),
        "{response}"
    );
    assert!(
        (lower..=bound).contains(&elapsed),
        "shielded frame GET answered after {elapsed:?}, expected {lower:?} to {bound:?}\n{response}"
    );
    assert_sigterm_drained(child, &log)?;
    Ok(())
}

#[test]
fn shipped_shield_refuses_put_without_writing_to_origin() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = ShippedShield::new("shipped-shield-read-only", None)?;
    let ReadyServer {
        child, addr, log, ..
    } = spawn_ready_server(
        fixture
            .command()
            .env("GRANARY_ALLOW_UNAUTHENTICATED_WRITES", "false"),
        READY_BOUND,
    )?;
    fixture.assert_verified_manifest_read(&log);
    let request = meta_write_request(release::VOLUME);
    let head = fixture
        .runtime
        .block_on(tls_request_head(addr, &fixture.chain, &request))
        .unwrap_or_else(|error| panic!("shielded PUT: {error}\n{}", captured(&log)));
    assert_eq!(fixture.writes.load(Ordering::Relaxed), 0, "{head}");
    assert!(head.starts_with("HTTP/1.1 405 "), "{head}");
    assert!(
        head.lines()
            .any(|line| line.eq_ignore_ascii_case("allow: GET")),
        "{head}"
    );
    assert_sigterm_drained(child, &log)?;
    Ok(())
}

enum OriginFault {
    HoldFirstExactRead(oneshot::Receiver<()>),
    MissingManifestBin,
    OversizedManifestError,
}

struct ShippedShield {
    _tasks: tokio::task::JoinSet<()>,
    runtime: tokio::runtime::Runtime,
    chain: PathBuf,
    key: PathBuf,
    endpoint: SocketAddr,
    root: GrainId,
    frame: release::Frame,
    manifest_range: String,
    reads: Arc<Mutex<Vec<String>>>,
    writes: Arc<AtomicUsize>,
    /// Holds the certificate files, the seeded release and any wire
    /// snapshot. Declared last so the other fields drop first; each test
    /// binds its server after the fixture, so the child exits before the
    /// directory is removed.
    _dir: scratch::ScratchDir,
}

impl ShippedShield {
    fn new(name: &str, fault: Option<OriginFault>) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = scratch_dir(name);
        let (chain, key) = mint_into(dir.path());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        let mut tasks = tokio::task::JoinSet::new();
        let origin = Arc::new(InMemory::new());
        let reads = Arc::new(Mutex::new(Vec::new()));
        let writes = Arc::new(AtomicUsize::new(0));
        let (endpoint, root, frame, manifest_range) = runtime.block_on(async {
            let (root, manifest) = release::seed(origin.clone(), dir.path()).await?;
            let frame = release::frame(&origin, GrainId::of(release::CONTENT)).await?;
            let manifest = release::frame(&origin, manifest).await?;
            assert_eq!(manifest.location, frame.location);
            let oversized_manifest_error =
                matches!(fault, Some(OriginFault::OversizedManifestError));
            let hold_first_exact_read = match fault {
                Some(OriginFault::HoldFirstExactRead(hold)) => Some(hold),
                Some(OriginFault::MissingManifestBin) => {
                    origin.delete(&manifest.location).await?;
                    None
                }
                Some(OriginFault::OversizedManifestError) | None => None,
            };
            let target = format!("/granary/{}", frame.location);
            let exact_range = range_header(frame.offset, frame.len);
            let manifest_range = range_header(manifest.offset, manifest.len);
            let error_range = oversized_manifest_error.then(|| manifest_range.clone());
            let hold = Arc::new(Mutex::new(hold_first_exact_read));
            let origin_reads = reads.clone();
            let origin_writes = writes.clone();
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                if request.method() == Method::PUT {
                    origin_writes.fetch_add(1, Ordering::Relaxed);
                }
                let mut blocked = None;
                let mut oversized_error = false;
                if request.uri().path() == target
                    && let Some(range) = request
                        .headers()
                        .get(header::RANGE)
                        .and_then(|range| range.to_str().ok())
                {
                    oversized_error = error_range.as_deref() == Some(range);
                    origin_reads
                        .lock()
                        .unwrap_or_else(|error| panic!("{error}"))
                        .push(range.to_owned());
                    if range == exact_range {
                        blocked = hold.lock().unwrap_or_else(|error| panic!("{error}")).take();
                    }
                }
                let origin = origin.clone();
                async move {
                    if oversized_error {
                        return Ok(Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(Full::new(Bytes::from(vec![b'x'; 16_384])))
                            .unwrap_or_else(|error| panic!("{error}")));
                    }
                    if let Some(blocked) = blocked {
                        let _released = blocked.await;
                    }
                    s3_get(origin, request).await
                }
            });
            let endpoint = start_origin(&mut tasks, service).await?;
            Ok::<_, Box<dyn std::error::Error>>((endpoint, root, frame, manifest_range))
        })?;
        Ok(Self {
            _tasks: tasks,
            runtime,
            chain,
            key,
            endpoint,
            root,
            frame,
            manifest_range,
            reads,
            writes,
            _dir: dir,
        })
    }

    fn command(&self) -> Command {
        shield_server_command(&self.chain, &self.key, self.endpoint, self.root)
    }

    fn frame_target(&self) -> (String, String) {
        let frame = &self.frame;
        (
            format!("/bin/{}", frame.bin.digest_hex()),
            range_header(frame.offset, frame.len),
        )
    }

    fn ranges(&self) -> Vec<String> {
        self.reads
            .lock()
            .unwrap_or_else(|error| panic!("{error}"))
            .clone()
    }

    #[track_caller]
    fn assert_verified_manifest_read(&self, log: &Mutex<String>) {
        assert_eq!(
            self.ranges(),
            [self.manifest_range.as_str()],
            "startup must read the manifest frame before serving any data\n{}",
            captured(log)
        );
    }
}

fn range_header(start: u64, len: u32) -> String {
    let end = start + u64::from(len) - 1;
    format!("bytes={start}-{end}")
}

async fn await_stats(
    log: &Arc<Mutex<String>>,
    exact_reads: u32,
    partial_reads: u32,
    frame_len: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let requests = exact_reads + partial_reads;
    let copied = u64::from(exact_reads) * u64::from(frame_len);
    let request_field = format!("\"requests\":{requests},");
    let origin_field = format!("\"origin_reads\":{},", 1 + partial_reads);
    let hit_field = format!("\"hits\":{},", exact_reads - 1);
    let copied_field = format!("\"copied_out_bytes\":{copied},");
    let native_field = format!("\"native_bytes\":{partial_reads}");
    let resident_field = format!("\"resident_bytes\":{frame_len},");
    let charged_field = format!("\"charged_bytes\":{frame_len},");
    // Verifying the fill charges the decoded frame as scratch alongside the encoded frame.
    let peak = u64::from(frame_len) + u64::try_from(release::CONTENT.len())?;
    let peak_field = format!("\"peak_charged_bytes\":{peak},");
    await_stats_line(log, |line| {
        line.contains(&request_field)
            && line.contains(&origin_field)
            && line.contains(&hit_field)
            && line.contains(&copied_field)
            && has_log_field(line, &native_field)
            && line.contains("\"verified_fills\":1,")
            && line.contains("\"resident_entries\":1,")
            && line.contains(&resident_field)
            && line.contains(&charged_field)
            && line.contains(&peak_field)
    })
    .await
}

async fn await_stats_line(
    log: &Arc<Mutex<String>>,
    matches: impl Fn(&str) -> bool,
) -> Result<(), Box<dyn std::error::Error>> {
    await_stats_line_after(log, 0, matches).await?;
    Ok(())
}

/// Waits for a matching stats event that was logged after the first `seen`
/// bytes of `log`, and returns how many bytes the log has up to its end.
async fn await_stats_line_after(
    log: &Arc<Mutex<String>>,
    seen: usize,
    matches: impl Fn(&str) -> bool,
) -> Result<usize, Box<dyn std::error::Error>> {
    tokio::time::timeout(READY_BOUND, async {
        let mut poll = tokio::time::interval(Duration::from_millis(100));
        loop {
            poll.tick().await;
            let logged = captured(log);
            let mut end = seen;
            for line in logged.get(seen..).unwrap_or_default().split_inclusive('\n') {
                end += line.len();
                if line.contains("\"level\":\"INFO\"")
                    && line.contains("\"message\":\"origin shield stats\"")
                    && matches(line)
                {
                    return end;
                }
            }
        }
    })
    .await
    .map_err(|_| format!("missing expected shield counters:\n{}", captured(log)).into())
}

async fn start_origin<S>(
    tasks: &mut tokio::task::JoinSet<()>,
    service: S,
) -> std::io::Result<SocketAddr>
where
    S: hyper::service::Service<
            Request<Incoming>,
            Response = Response<Full<Bytes>>,
            Error = Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("binding the loopback S3 fixture: {error}"),
            )
        })?;
    let endpoint = listener.local_addr()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the loopback origin serves requests while the parent waits for child readiness"
    )]
    let _task = tasks.spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _result = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service.clone())
                .await;
        }
    });
    Ok(endpoint)
}

async fn assert_frame_response(
    addr: SocketAddr,
    chain: &Path,
    path: &str,
    range: &str,
    expected: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let body = tokio::time::timeout(
        READY_BOUND,
        frame_response(addr, chain, path, range, expected.len()),
    )
    .await??;
    assert_eq!(body, expected);
    Ok(())
}

async fn frame_response(
    addr: SocketAddr,
    chain: &Path,
    path: &str,
    range: &str,
    len: usize,
) -> std::io::Result<Vec<u8>> {
    let request = frame_request(path, range);
    let stream = send_tls_request(addr, chain, request.as_bytes()).await?;
    let mut stream = tokio::io::BufReader::new(stream);
    let head = read_response_head(&mut stream).await?;
    let head = std::str::from_utf8(&head)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let mut lines = head.split_inclusive("\r\n");
    let status = lines.next().unwrap_or_default();
    assert!(status.starts_with("HTTP/1.1 206 "), "{status}");
    let extent = range
        .strip_prefix("bytes=")
        .ok_or_else(|| std::io::Error::other("missing byte range"))?;
    let content_range = format!("content-range: bytes {extent}/*\r\n");
    let content_length = format!("content-length: {len}\r\n");
    let range_seen = lines
        .clone()
        .any(|line| line.eq_ignore_ascii_case(&content_range));
    let length_seen = lines.any(|line| line.eq_ignore_ascii_case(&content_length));
    assert!(range_seen, "missing {content_range:?}");
    assert!(length_seen, "missing {content_length:?}");
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

const FRAME_REQUEST_ID: &str = "series-shield-frame-request";

/// Builds an HTTP/1.1 frame request with a sentinel for the metrics leak check.
fn frame_request(path: &str, range: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {HOST}\r\nRange: {range}\r\nGranary-Request-Id: {FRAME_REQUEST_ID}\r\n\r\n"
    )
}

async fn s3_get(
    store: Arc<InMemory>,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let response = || {
        Response::builder()
            .header(header::LAST_MODIFIED, "Mon, 01 Jan 2024 00:00:00 GMT")
            .header(header::ETAG, "\"object\"")
    };
    let empty = |status| {
        response()
            .status(status)
            .header(header::CONTENT_LENGTH, 0)
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|error| panic!("{error}"))
    };
    let body = if let Some(key) = request.uri().path().strip_prefix("/granary/") {
        s3::get_object(&store, key).await.ok().flatten()
    } else {
        None
    };
    let Some(body) = body.filter(|body| !body.is_empty() && request.method() == Method::GET) else {
        return Ok(empty(StatusCode::NOT_FOUND));
    };
    let range = request
        .headers()
        .get(header::RANGE)
        .and_then(s3::parse_range);
    Ok(s3::object_response(response(), body, range).map_or_else(
        || empty(StatusCode::RANGE_NOT_SATISFIABLE),
        |response| response.map(Full::new),
    ))
}
