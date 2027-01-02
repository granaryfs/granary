// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! What `gran` says after a real TLS handshake fails: the key exchange it needs
//! when the server refused without a reason, and nothing about it otherwise.

// `gran mount` checks for Linux before it connects.
#![cfg(target_os = "linux")]

use std::convert::Infallible;
use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::process::Output;

use granary_client::HANDSHAKE_REFUSED_REMEDY;
use granary_core::overlay_discard::hex;
use granary_net::{
    config::render_tls_pin,
    http_fixture::{LoopbackTls, client_identity_pem, loopback_runtime, serving_key},
};
use granary_store::crypto::SigningKey;
use http_body_util::Full;
use hyper::{Request, Response, body::Bytes, body::Incoming};

#[expect(
    dead_code,
    reason = "these rows use only the home directory of the shared helpers"
)]
mod support;
use support::Home;

const SEED: [u8; 32] = [1; 32];

/// A home with a source, a mountpoint, a cache and a client identity.
#[expect(
    clippy::disallowed_methods,
    reason = "creates fixtures inside the test-owned home"
)]
fn prepared_home() -> Home {
    let home = Home::new();
    for name in ["source", "mountpoint", "cache"] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(home.0.join(name))
            .unwrap_or_else(|error| panic!("create {name}: {error}"));
    }
    let (certificate, key) = client_identity_pem();
    for (name, bytes) in [
        ("client.cert", certificate.as_bytes()),
        ("client.key", key.as_bytes()),
        ("seed", &SEED),
    ] {
        home.file(name, bytes);
        fs::set_permissions(home.0.join(name), fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|error| panic!("set the mode of {name}: {error}"));
    }
    home
}

/// Runs one of [`COMMANDS`] against a server and returns what it printed.
fn run_command((what, command): (&str, &str), endpoint: &str, pin: &str) -> Output {
    let signer = SigningKey::from_seed(&SEED).unwrap_or_else(|error| panic!("signer: {error}"));
    let root_key = format!("ed25519:{}", hex(signer.public_key()));
    let mut args: Vec<_> = command.split(' ').collect();
    args.extend(["--endpoint", endpoint, "--pin", pin]);
    if args.first() != Some(&"publish") {
        args.extend(["--root-key", &root_key]);
    }
    prepared_home()
        .command()
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run {what}: {error}"))
}

/// The commands that connect to a server.
const COMMANDS: [(&str, &str); 4] = [
    ("gran cat", "cat example hello"),
    ("gran mount", "mount example mountpoint --cache-dir cache"),
    (
        "gran publish",
        "publish store source example --key-seed seed",
    ),
    (
        "writable gran mount",
        "mount example mountpoint --cache-dir cache --writable --store-dir store --key-seed seed \
         --credential-context operator --client-cert client.cert --client-key client.key",
    ),
];

fn start_server(runtime: &tokio::runtime::Runtime) -> LoopbackTls {
    LoopbackTls::start(runtime, || {
        |_request: Request<Incoming>| async {
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
        }
    })
}

/// Every command keeps its text and exit status and adds the same sentence.
#[test]
fn refused_handshake_names_the_needed_key_exchange() {
    let runtime = loopback_runtime();
    let server = start_server(&runtime);
    server.use_classical_key_exchange();

    let pin = render_tls_pin(&server.pin);
    for (command, line) in COMMANDS.into_iter().zip([
        "gran cat: remote: store: transport: client error (Connect): received fatal alert: \
         HandshakeFailure.",
        "gran mount: remote: store: transport: client error (Connect): received fatal alert: \
         HandshakeFailure.",
        "gran publish: local-error: authority TLS or connection failed before submission.",
        "gran mount: GranaryFS could not reach the authority or get its answer, so restore \
         service before retrying (WritableAuthorityUnavailable).",
    ]) {
        let (what, _) = command;
        let output = run_command(command, &server.endpoint, &pin);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let expected = format!("{line} {HANDSHAKE_REFUSED_REMEDY}");
        assert_eq!(output.status.code(), Some(1), "{what}: {stderr}");
        assert!(
            stderr.lines().any(|printed| printed == expected),
            "{what}: {stderr}"
        );
        assert_eq!(
            stderr.matches(HANDSHAKE_REFUSED_REMEDY).count(),
            1,
            "{what}: {stderr}"
        );
    }
}

/// A wrong pin, a TLS 1.2 server and a refused connection have other causes, so
/// no command mentions the key exchange.
#[test]
fn other_failed_connections_do_not_name_the_key_exchange() {
    let runtime = loopback_runtime();
    let wrong_pin = start_server(&runtime);
    wrong_pin.replace_acceptor(serving_key().0);
    let tls12 = start_server(&runtime);
    tls12.use_tls12();
    let pin = render_tls_pin(&tls12.pin);
    let closed_port = TcpListener::bind("127.0.0.1:0").unwrap();
    let refusing = format!("https://{}", closed_port.local_addr().unwrap());
    drop(closed_port);

    for (case, server, endpoint, pin) in [
        (
            "wrong pin",
            Some(&wrong_pin),
            wrong_pin.endpoint.as_str(),
            &render_tls_pin(&wrong_pin.pin),
        ),
        (
            "TLS 1.2 server",
            Some(&tls12),
            tls12.endpoint.as_str(),
            &pin,
        ),
        ("refused connection", None, refusing.as_str(), &pin),
    ] {
        for command in COMMANDS {
            let (what, _) = command;
            let accepts = server.map(LoopbackTls::accepts);
            let output = run_command(command, endpoint, pin);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{case}, {what}: {stderr}");
            assert!(
                !stderr.contains("X25519MLKEM768"),
                "{case}, {what}: {stderr}"
            );
            assert!(
                !stderr.contains("TLS handshake"),
                "{case}, {what}: {stderr}"
            );
            if let Some(server) = server {
                assert!(
                    Some(server.accepts()) > accepts,
                    "{case}, {what}: the command did not connect"
                );
            } else if ["gran cat", "gran mount"].contains(&what) {
                // The two other commands print a fixed phrase without the reason.
                assert!(
                    stderr.contains("Connection refused"),
                    "{case}, {what}: {stderr}"
                );
            }
        }
    }
}
