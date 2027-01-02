// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The production composition root.
//!
//! It reads the environment,
//! builds a runtime, registers the shutdown signals, loads the TLS
//! material, constructs the store and the service, binds, says it is
//! listening, and drives the selected host. The libraries define the
//! admission order, drain budget, accept envelope and exit codes. The
//! composition required by [`run_authority_host`]'s contract is spelled
//! here: write drain begins before transport shutdown is forwarded, and
//! the accept loop's deadline equals the host budget.
//!
//! **Without an authority, storage is read-only by default.**
//! `GRANARY_ALLOW_UNAUTHENTICATED_WRITES=true` admits writes from every
//! TLS peer in unshielded standalone serving. An unset variable or `false`
//! keeps the service read-only. Shielded startup refuses `true`, and all
//! modes refuse values other than `true` and `false`. In authority mode
//! enrollment governs writes, so setting the variable at all refuses startup.
//!
//! **The STORE schema lives in [`granary_server::config`], not here.**
//! This file reads `GRANARY_LISTEN` and the two TLS paths — the boot
//! minimum a composition root cannot delegate. It calls `config::store_from_env`
//! for ordinary startup or `config::shield::store_from_env` for shielded startup,
//! which installs the bounded S3 error-body connector. Both constructors build
//! the selected store and return its dispatch deadline.
//! Two forms exist: `memory:` (no deadline — an in-process map cannot
//! stop answering) and `s3:` (thirty seconds). Any other value is a
//! startup refusal naming the variable.
//!
//! **Authority mode composes [`run_authority_host`].** Complete authority
//! configuration requires the real Linux boot ID.
//! Recovery finishes on a dedicated thread before the serve callback binds
//! and announces readiness. Every shutdown cause cancels writes before
//! transport drain, under one host budget. The process exits with the host's
//! code while its runtime remains alive.
//!
//! **Arguments select the command line, before anything of `serve`'s is
//! read.** With no arguments the binary serves. Top-level help and version
//! write to stdout and exit. `demo` starts its own serving
//! runtime and exits 2 on startup failure. The local administrative commands
//! are `enrollment` ([`run_command_line`]), `debug-grant`
//! ([`run_debug_grant_command_line`]), `support-export`, `initialise` and `unfence`:
//! `0` done, `64` usage,
//! `65` refused, `74` I/O or publication uncertainty. Enrollment and grant
//! and lifecycle verbs use `65` for I/O before publication and `74` from publication on;
//! support export uses `74` for all I/O failures. An unknown first argument
//! is a usage exit. Support export runs before any environment read, with
//! argv, the wall Clock and bounded final reporting. The other verbs receive
//! enrollment randomness, grant Clock and standard streams.

// `disallowed_types` is `allow` on the workspace line. This binary is its
// own crate root, so the library's opt-in does not reach it: it opts in
// for the same reasons, hash-iteration order and aws-lc's generator,
// which `clippy.toml` bans outside the cryptographic-randomness seam's
// one sanctioned construction.
#![deny(clippy::disallowed_types)]

mod demo;
mod loopback_identity;
mod metrics_export;
/// The integration tests' exclusive scratch guard: `scratch` claims a fresh
/// directory with `mkdtemp`, and the guard removes only that directory when
/// dropped, including on unwind. `tests/scratch_guard.rs` tests the guard.
#[cfg(test)]
#[path = "../tests/support/scratch.rs"]
mod scratch;
mod shield_stats;
#[cfg(test)]
#[path = "../tests/fixtures/shield_release.rs"]
mod shield_test_release;
#[cfg(test)]
#[path = "main/tests.rs"]
mod tests;

use std::ffi::OsStr;
use std::future::Future as _;
use std::io::Write as _;
use std::net::ToSocketAddrs as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use granary_core::binstore::BinStore;
use granary_core::clock::Clock;
use granary_core::rng::ProcessRng;
use granary_core::rootstore::RootStore;
use granary_core::sheaf::Timestamp;
use granary_net::accept::{AcceptConfig, SHUTDOWN_DEADLINE, serve};
use granary_net::secure_random::OsSecureRandom;
use granary_net::tls::{ClientAuth, TlsConfigError, server_tls_config};
use granary_server::config::ENV_ALLOW_UNAUTHENTICATED_WRITES;
use granary_server::config::shield::Shield;
use granary_server::metrics::{MetricsMode, ObservedStore};
use granary_server::{
    AuthorityParts, COMMAND_LINE_USAGE, EXIT_IO_FAILED, EXIT_STARTUP_FAILED, EXIT_USAGE,
    EXIT_VERB_DONE, EnrollmentReader, FileLog, GrainService, Pause, PrincipalControls,
    VolumeConfig, WireSnapshotRequest, config, host_boot_id, race, report_bounded,
    run_authority_host, run_command_line, run_debug_grant_command_line, serve_and_exit,
    shutdown_trigger, worker_threads,
};
use granary_store::backend::GranaryStore;
use granary_store::crypto::TrustedKeys;
use granary_store::shield::ShieldedStore;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tracing_subscriber::{EnvFilter, filter::LevelFilter};

/// Where to listen: `host:port`.
///
/// The port may be `0` — `127.0.0.1:0` is the tested spelling and what
/// the process tests use, with the BOUND address recovered from the
/// readiness line. A bare `:0` is NOT a supported form: the string goes
/// to `ToSocketAddrs` as written, and an empty host is the platform
/// resolver's business rather than a `GranaryFS` contract, so it lands on the
/// ordinary unparseable-value refusal below.
const LISTEN: &str = "GRANARY_LISTEN";

/// The PEM file holding the certificate CHAIN.
const TLS_CERT: &str = "GRANARY_TLS_CERT";

/// The PEM file holding the private key.
const TLS_KEY: &str = "GRANARY_TLS_KEY";

const RUST_LOG: &str = "RUST_LOG";

/// This server's configured `{base}` (§4.1) is empty. The plumbing exists so
/// the configuration surface has somewhere to land.
const BASE: &str = "";

/// The wire-byte snapshot destination — a harness sets this on
/// the command line of exactly the server process it is for, never
/// exported into its own environment where every child would inherit
/// it. Absent in production.
const WIRE_SNAPSHOT: &str = "GRANARY_WIRE_SNAPSHOT";
/// The run id stamped into the snapshot, verbatim.
const WIRE_RUN_ID: &str = "GRANARY_WIRE_RUN_ID";
/// The role stamped into the snapshot, verbatim.
const WIRE_ROLE: &str = "GRANARY_WIRE_ROLE";

/// Apply [`ENV_ALLOW_UNAUTHENTICATED_WRITES`] to the selected serving mode.
///
/// Outside authority mode nothing authenticates a writer: TLS asks for no
/// client certificate, so every peer that completes a handshake could `PUT`
/// bins, meta, roots and hints for any volume. Root writes are create-only,
/// and the head is the root at the highest usable seq (`1..=u64::MAX - 1`), so a
/// junk root becomes the head and blocks ordinary publishing until a root at a
/// higher seq replaces it; at `u64::MAX - 1` no later publish can. Writes are
/// therefore off by default. Unshielded standalone serving admits them with
/// `true` and stays read-only with `false` or an unset variable. Shield
/// configuration rejects `true`, and this parser rejects values other than
/// `true` and `false`. In authority mode enrollment decides who writes, so
/// setting the variable at all refuses startup.
fn unauthenticated_writes(
    value: Option<&std::ffi::OsStr>,
    authority: bool,
) -> Result<bool, String> {
    let Some(value) = value else {
        return Ok(false);
    };
    if authority {
        return Err(format!(
            "{ENV_ALLOW_UNAUTHENTICATED_WRITES}: not available in authority mode, where enrolled \
             client certificates decide who writes"
        ));
    }
    match value.to_str() {
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        _ => Err(format!(
            "{ENV_ALLOW_UNAUTHENTICATED_WRITES}: expected `true` or `false`"
        )),
    }
}

/// Read `name` from the environment the way [`wire_snapshot_env`] needs
/// to: `Some` for genuinely SET (whatever the bytes), `None` only for
/// genuinely UNSET.
///
/// `std::env::var(name).ok()` collapses TWO different `VarError` variants
/// onto the same `None`: `NotPresent` (the variable is unset, the
/// intended case) and `NotUnicode` (the variable IS set, to a byte
/// string that is not valid UTF-8). A Unix environment variable is
/// bytes, not text, and `GRANARY_WIRE_SNAPSHOT` is a PATH — a scratch
/// filename containing an arbitrary byte is exactly the operator input
/// this variable exists to carry. A caller that cannot tell "unset"
/// from "set but unreadable" would fold a non-UTF-8 path into the
/// `(None, None, None)` arm below and run the ENTIRE instrumented run
/// uninstrumented and silent — the very failure the all-or-nothing rule
/// exists to refuse — or, with only one of three variables affected
/// this way, report a set variable as unset in the refusal text,
/// misleading whoever reads it.
///
/// So this refuses OUTRIGHT, naming the variable, rather than folding
/// the ambiguity into `None`: a value this process cannot read as text
/// cannot be validated as a run id, a role, or a path either, and a
/// startup refusal that names the byte-lossy variable is a strictly
/// more informative failure than a process that quietly never
/// instruments anything.
fn wire_env_var(name: &str) -> Option<String> {
    match std::env::var_os(name) {
        None => None,
        Some(value) => match value.into_string() {
            Ok(value) => Some(value),
            Err(raw) => startup_failure(&format!(
                "{name} is set but is not valid UTF-8 ({}) — a wire-snapshot \
                 variable must be legible text",
                raw.display()
            )),
        },
    }
}

/// The wire-snapshot request the environment describes, or
/// `None` — ALL THREE `GRANARY_WIRE_*` variables or none, the same
/// all-or-nothing rule the CLI's `--wire-snapshot`/`--wire-run-id`/
/// `--wire-role` trio uses. A harness that set one but not the other two
/// almost certainly meant to set all three; running uninstrumented and
/// silent is a worse failure than refusing to start.
///
/// **PRESENCE is not enough.** When all three are set, their VALUES are
/// also validated here, through `granary_server::wire_snapshot_trio_is_valid`
/// — the same check the library's own shutdown-time writer makes. An
/// empty destination path, an empty run id, or a role outside the closed
/// vocabulary each refuses at startup, not only after a whole run has
/// already been served.
fn wire_snapshot_env() -> Option<(String, String, String)> {
    // Use `wire_env_var`, not `std::env::var(..).ok()` — see that
    // function's own doc for the set-but-non-UTF-8 gap this closes.
    let path = wire_env_var(WIRE_SNAPSHOT);
    let run_id = wire_env_var(WIRE_RUN_ID);
    let role = wire_env_var(WIRE_ROLE);
    match (path, run_id, role) {
        (Some(path), Some(run_id), Some(role)) => {
            // Validate the trio HERE with the same check the library's own
            // shutdown-time writer makes: a `PRESENT`
            // trio can still be malformed (an empty path, an empty run
            // id, a role outside the closed vocabulary), and that must
            // be a startup refusal like any other misconfigured
            // variable, never a failure discovered only after a whole
            // run has already been served.
            //
            // `dest` is part of this
            // check — `wire_snapshot_trio_is_valid`'s own name promises a
            // TRIO, and validating only `run_id`/`role` lets
            // `GRANARY_WIRE_SNAPSHOT=""` (an unexpanded shell variable)
            // pass startup, serve the entire instrumented run, and only THEN
            // produce a stray `.tmp` in the process's current working
            // directory and a silent non-write at
            // [`granary_server::EXIT_DRAINED`].
            if let Err(error) = granary_server::wire_snapshot_trio_is_valid(
                std::path::Path::new(&path),
                &run_id,
                &role,
            ) {
                startup_failure(&format!(
                    "{WIRE_SNAPSHOT}={path:?}, {WIRE_RUN_ID}={run_id:?} and {WIRE_ROLE}={role:?} \
                     do not form a legal wire-snapshot trio: {error}"
                ));
            }
            Some((path, run_id, role))
        }
        (None, None, None) => None,
        (path, run_id, role) => startup_failure(&format!(
            "{WIRE_SNAPSHOT} ({}), {WIRE_RUN_ID} ({}) and {WIRE_ROLE} ({}) must be set together \
             or not at all",
            presence(path.as_ref()),
            presence(run_id.as_ref()),
            presence(role.as_ref()),
        )),
    }
}

/// Whether an `Option` the operator supplied is set — the three-word
/// fragment [`wire_snapshot_env`]'s refusal names each variable with.
fn presence<T>(value: Option<&T>) -> &'static str {
    if value.is_some() { "set" } else { "unset" }
}

fn startup_log_filter(value: Option<&OsStr>) -> Result<EnvFilter, &'static str> {
    let value = value
        .unwrap_or_default()
        .to_str()
        .ok_or("malformed RUST_LOG: expected Unicode")?;
    // The tracing parser takes offsets from trimmed directives and slices
    // the original text. Align those offsets without dropping blank directives.
    let directives = value
        .split(',')
        .map(|directive| {
            let leading_trimmed = directive.trim_start();
            if leading_trimmed.is_empty() {
                directive
            } else {
                leading_trimmed
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    // Keep the refusal independent of the operator-supplied directive text.
    EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .parse(directives)
        .map_err(|_| "malformed RUST_LOG: invalid filter directive")
}

/// Starts the configured data service or dispatches a local command.
#[expect(
    clippy::too_many_lines,
    reason = "composition preserves startup ordering and ownership across the two host branches"
)]
fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if !args.is_empty() && !matches!(args.as_slice(), [word] if word == "serve") {
        command_line(&args);
    }

    let authority =
        config::authority::authority_from_env().unwrap_or_else(|reason| startup_failure(&reason));

    if authority.is_some() {
        let wire_variables: Vec<_> = [WIRE_SNAPSHOT, WIRE_RUN_ID, WIRE_ROLE]
            .into_iter()
            .filter(|name| std::env::var_os(name).is_some())
            .collect();
        if !wire_variables.is_empty() {
            startup_failure(&format!(
                "{}: wire snapshot is not available in authority mode",
                wire_variables.join(", ")
            ));
        }
    }
    let allow_unauthenticated_writes = unauthenticated_writes(
        std::env::var_os(ENV_ALLOW_UNAUTHENTICATED_WRITES).as_deref(),
        authority.is_some(),
    )
    .unwrap_or_else(|reason| startup_failure(&reason));
    let shield = config::shield::from_env(authority.is_some(), allow_unauthenticated_writes)
        .unwrap_or_else(|reason| startup_failure(&reason));
    let shield_wire_env = shield.as_ref().and_then(|_| wire_snapshot_env());
    let authority = authority.map(|config| {
        let boot = host_boot_id().unwrap_or_else(|reason| startup_failure(&reason.to_string()));
        (config, boot)
    });

    let listen = required(LISTEN);
    let cert_path = required(TLS_CERT);
    let key_path = required(TLS_KEY);
    let metrics_config = config::metrics::from_env(&listen, std::path::Path::new(&key_path))
        .unwrap_or_else(|reason| startup_failure(&reason));

    // PINNED rather than left to tokio's default, and the value is the
    // same one tokio would have picked. The verify permit count is
    // `workers - 1`, which only means "leave a worker free" if the two
    // figures are the SAME figure — a default read independently by the
    // runtime and by the service is two figures that agree by
    // coincidence, and a tokio release that moved its default would
    // break the relation with nothing anywhere saying so.
    let workers = worker_threads();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        // Both drivers, which `serve_and_exit` documents as a caller
        // obligation: the drain calls `tokio::time::timeout` and the
        // accept loop needs I/O.
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => startup_failure(&format!("building the runtime: {error}")),
    };

    let grant_host = {
        let _entered = runtime.enter();
        granary_server::DebugGrantHost::new(&mut OsSecureRandom::new()).unwrap_or_else(|error| {
            startup_failure(&format!("drawing server incarnation: {error}"))
        })
    };
    let filter = startup_log_filter(std::env::var_os(RUST_LOG).as_deref())
        .unwrap_or_else(|reason| startup_failure(reason));
    // Startup and runtime events share the lossy stderr sink. A synchronous
    // write to a backpressured stderr can block a runtime worker. If enough
    // workers block, the time driver cannot enforce the drain deadline.
    // Dropped lines are counted and reported in-stream.
    let sink = granary_server::lossy_stderr();
    let (capture, subscriber) = grant_host.subscriber(filter, sink, authority.is_some());
    tracing_subscriber::util::SubscriberInitExt::init(subscriber);

    // Inside a runtime context, and the guard is load-bearing rather than
    // tidy: `tokio::signal::unix::signal` PANICS outside one instead of
    // returning `Err`. Registered BEFORE the listener exists, so the
    // window in which the process is reachable but a signal would hit the
    // default disposition never opens.
    let signalled = {
        let _entered = runtime.enter();
        match shutdown_trigger() {
            Ok(trigger) => trigger,
            Err(error) => startup_failure(&format!("registering SIGTERM/SIGINT: {error}")),
        }
    };

    let clock = Arc::new(WallClock);
    let client_auth =
        authority
            .as_ref()
            .map_or(ClientAuth::None, |(config, _)| ClientAuth::Enrolled {
                ca: certificate_chain_for(&config.client_ca, config::authority::ENV_CLIENT_CA),
                clock: clock.clone(),
            });
    let tls = Arc::new(
        match server_tls_config(
            certificate_chain(&cert_path),
            private_key(&key_path),
            client_auth,
        ) {
            Ok(config) => config,
            Err(error) => {
                #[expect(
                    clippy::unnecessary_debug_formatting,
                    reason = "escape arbitrary path bytes in startup diagnostics"
                )]
                let reason = match (&error, authority.as_ref()) {
                    (
                        TlsConfigError::NoClientCa
                        | TlsConfigError::ClientCa { .. }
                        | TlsConfigError::Verifier(_),
                        Some((config, _)),
                    ) => format!(
                        "{}={:?}: {error}",
                        config::authority::ENV_CLIENT_CA,
                        config.client_ca
                    ),
                    _ => format!(
                        "the TLS configuration from {TLS_CERT} and {TLS_KEY} was refused: {error}"
                    ),
                };
                startup_failure(&reason);
            }
        },
    );

    let (mut export, data_addrs) =
        metrics_config.map_or((None, None), |(endpoint, config, addresses)| {
            let mode = if authority.is_some() {
                MetricsMode::Authority
            } else {
                shield
                    .as_ref()
                    .map_or(MetricsMode::Standalone, Shield::metrics_mode)
            };
            let exporter = metrics_export::Export::start(endpoint, config, mode)
                .unwrap_or_else(|reason| startup_failure(&reason));
            (Some(exporter), Some(addresses))
        });
    let metrics = export.as_ref().map(|export| export.metrics.clone());

    // Both store constructors run under the runtime guard because either
    // can select `s3:`, whose HTTP client depends on the reactor. Shielded
    // startup installs the bounded S3 error-body connector.
    let store_config = {
        let _entered = runtime.enter();
        let store = if shield.is_some() {
            config::shield::store_from_env()
        } else {
            config::store_from_env()
        };
        store.unwrap_or_else(|reason| startup_failure(&reason))
    };
    for variable in &store_config.ignored_proxy_variables {
        tracing::warn!(
            variable,
            "set in the environment and ignored: the store connects directly"
        );
    }

    let remote_uploads = store_config.remote_uploads;
    if let Some((config, boot)) = authority {
        // Resolution may block, so finish it on the main thread before the
        // host is polled. Readiness still requires binding only in its callback.
        let addresses: Vec<_> = data_addrs.unwrap_or_else(|| {
            listen
                .to_socket_addrs()
                .unwrap_or_else(|error| startup_failure(&format!("{LISTEN}={listen:?}: {error}")))
                .collect()
        });
        if addresses.is_empty() {
            startup_failure(&format!("{LISTEN}={listen:?}: no addresses resolved"));
        }
        #[cfg(feature = "crash-points")]
        granary_server::install_host_test_plan()
            .unwrap_or_else(|error| startup_failure(&format!("host test plan: {error}")));
        // Both readers walk the enrollment directory, which can stall. The
        // host cannot act on a signal while its own task is blocked, so the
        // walks finish on a thread of their own before it starts.
        let mut signalled = std::pin::pin!(signalled);
        let opened = {
            let store = ObservedStore::new(
                GranaryStore::new(Arc::clone(&store_config.store)),
                metrics.clone(),
            );
            let deadline = store_config.dispatch_deadline;
            let directory = config.enrollment_dir.clone();
            let accept_unsupported = config.accept_unsupported_filesystem;
            let grant_host = grant_host.clone();
            let worker = std::thread::Builder::new().name("enrollment-readers".to_owned());
            runtime.block_on(run_unless_shutdown(worker, signalled.as_mut(), move || {
                let reader = EnrollmentReader::open(&directory, accept_unsupported)?;
                let service = GrainService::with_deadline(Arc::new(store), BASE, workers, deadline)
                    .with_bin_range_pieces()
                    .with_remote_uploads(remote_uploads)
                    .with_debug_grants(&grant_host, &directory, accept_unsupported, capture)?;
                Ok::<_, granary_server::ReaderStartError>((reader, service))
            }))
        };
        let (reader, service) = match opened {
            Ok(Some(Ok(opened))) => opened,
            Ok(Some(Err(error))) => startup_failure(&format!(
                "{}: {error}",
                config::authority::ENV_ENROLLMENT_DIR,
            )),
            Err(error) => startup_failure(&format!("opening the enrollment readers: {error}")),
            // The data listener and engine have yet to start. Process exit
            // closes the metrics socket if it is already bound.
            // The exit does not wait for a stalled walk.
            Ok(None) => std::process::exit(granary_server::EXIT_DRAINED),
        };
        let volumes: Vec<_> = config
            .volumes
            .iter()
            .map(|(volume, keys)| {
                let keys = TrustedKeys::new(keys.iter().copied()).unwrap_or_else(|error| {
                    startup_failure(&format!(
                        "{}: {error}",
                        config::authority::publisher_keys_variable(volume)
                    ))
                });
                VolumeConfig::new(volume.clone(), keys)
            })
            .collect();
        let controls = Arc::new(PrincipalControls::new(config.controls, clock.clone()));
        let counters = Arc::new(granary_server::refusals::RefusalCounters::default());
        let engine_reader = reader.clone();
        let state_dir = config.state_dir.clone();
        let accept_unsupported = config.accept_unsupported_filesystem;
        let unfence = granary_server::unfence_step(&state_dir, accept_unsupported);
        let engine_store = ObservedStore::new(
            GranaryStore::new(Arc::clone(&store_config.store)),
            metrics.clone(),
        );
        let mut admission = store_config.admission;
        if let Some(metrics) = metrics {
            admission = admission.with_metrics(metrics);
        }
        let budget = SHUTDOWN_DEADLINE;
        let support_path = config.enrollment_dir.join("SUPPORT");
        let support_configuration = granary_server::retain_configuration(
            &config,
            grant_host.incarnation(),
            workers,
            budget,
            store_config.dispatch_deadline,
        )
        .inspect_err(|error| {
            tracing::warn!(reason = error.0, "support configuration projection refused");
        })
        .ok();
        let exit = runtime.block_on(run_authority_host(
            boot,
            move |seat| async move {
                let log = match FileLog::new(&state_dir, accept_unsupported) {
                    Ok(log) => log,
                    Err(error) => {
                        seat.not_built(format!("{}: {error}", config::authority::ENV_STATE_DIR));
                        return;
                    }
                };
                if let Err(error) = log.require_separate_enrollment(&engine_reader) {
                    seat.not_built(error);
                    return;
                }
                let intent_store = log.intent_store();
                let volumes = volumes
                    .into_iter()
                    .map(|v| v.with_intents(Arc::clone(&intent_store)))
                    .collect();
                let parts = AuthorityParts {
                    log,
                    store: engine_store,
                    admission,
                    clock: WallClock,
                    rng: ProcessRng::new(),
                    secure_random: OsSecureRandom::new(),
                    pause: TimerPause,
                };
                if let Some(driver) = seat.start(parts, volumes).await {
                    let _end = driver.run().await;
                }
            },
            move |handle, mut shutdown| {
                let mut service =
                    service.with_authority_writes(reader, controls, counters, &config, handle);
                // The callback is synchronous, already inside block_on's
                // runtime context. Conversion registers the nonblocking socket.
                let listener =
                    std::net::TcpListener::bind(addresses.as_slice()).map_err(|error| {
                        std::io::Error::new(error.kind(), format!("{LISTEN}={listen:?}: {error}"))
                    })?;
                listener.set_nonblocking(true)?;
                let listener = tokio::net::TcpListener::from_std(listener)?;
                let addr = listener.local_addr()?;
                let support = support_configuration.map(|configuration| {
                    granary_server::SupportWriter::new(
                        &support_path,
                        accept_unsupported,
                        granary_server::bound_configuration(configuration, addr),
                        clock,
                        service.clone(),
                    )
                });
                let draining = service.draining();
                let mut accept = AcceptConfig {
                    shutdown_deadline: budget,
                    ..AcceptConfig::default()
                };
                if let Some(export) = &export {
                    service = export.with_metrics(service, &mut accept);
                }
                Ok::<_, std::io::Error>(async move {
                    #[cfg(feature = "crash-points")]
                    granary_server::hold_host_test_worker();
                    let maintenance = intent_maintenance(
                        &service,
                        shutdown.clone(),
                        &grant_host,
                        addr,
                        &mut || {
                            if let Some(export) = &mut export {
                                export.ready::<()>(service.wire_bytes(), accept.clone(), None);
                            }
                        },
                    )
                    .await;
                    let support_shutdown = shutdown.clone();
                    let sampling = async move {
                        if let Some(writer) = support {
                            writer.run(support_shutdown).await;
                        }
                    };
                    let (transport, transport_shutdown) = tokio::sync::watch::channel(false);
                    let forward = async move {
                        while !*shutdown.borrow_and_update() {
                            if shutdown.changed().await.is_err() {
                                break;
                            }
                        }
                        drop(export);
                        draining.begin();
                        #[cfg(feature = "crash-points")]
                        granary_server::observe_host_test_forward(
                            &draining,
                            accept.shutdown_deadline,
                        );
                        let _sent = transport.send(true);
                    };
                    let serving = serve(listener, tls, service.clone(), transport_shutdown, accept);
                    tokio::pin!(serving, forward, sampling, maintenance);
                    let mut sampled = false;
                    let mut forwarded = false;
                    let mut maintained = false;
                    std::future::poll_fn(|cx| {
                        if !sampled && sampling.as_mut().poll(cx).is_ready() {
                            sampled = true;
                        }
                        if !forwarded && forward.as_mut().poll(cx).is_ready() {
                            forwarded = true;
                        }
                        if !maintained && maintenance.as_mut().poll(cx).is_ready() {
                            maintained = true;
                        }
                        serving.as_mut().poll(cx)
                    })
                    .await
                })
            },
            signalled,
            budget,
            unfence,
        ));
        if let Some(reason) = &exit.reason {
            tracing::error!(reason, "authority host stopped");
            let line = if exit.code == EXIT_STARTUP_FAILED {
                format!("startup failed: {reason}\n")
            } else {
                format!("authority host stopped (exit {}): {reason}\n", exit.code)
            };
            // Only the bounded diagnostic wait precedes the host's immediate exit.
            // No join, runtime destruction or snapshot write delays process exit.
            report_bounded(line);
        }
        std::process::exit(exit.code);
    }

    Standalone {
        runtime,
        tls,
        listen,
        grant_host,
        capture,
        allow_unauthenticated_writes,
        remote_uploads,
        shield_wire_env,
        export,
    }
    .run(
        shield.map(|shield| shield.with_metrics(metrics.is_some())),
        ObservedStore::new(GranaryStore::new(store_config.store), metrics),
        store_config.dispatch_deadline,
        workers,
        signalled,
        |runtime, listen| match data_addrs.as_deref() {
            Some(addresses) => bind_standalone(runtime, listen, addresses),
            None => bind_standalone(runtime, listen, listen),
        },
    );
}

/// The plain and shielded stores share the standalone serve path.
struct Standalone {
    runtime: tokio::runtime::Runtime,
    tls: Arc<rustls::ServerConfig>,
    listen: String,
    grant_host: granary_server::DebugGrantHost,
    capture: granary_server::CaptureHandle,
    allow_unauthenticated_writes: bool,
    remote_uploads: bool,
    shield_wire_env: Option<(String, String, String)>,
    export: Option<metrics_export::Export>,
}

/// Binds the data endpoint and obtains the address for the readiness event.
fn bind_standalone(
    runtime: &tokio::runtime::Runtime,
    listen: &str,
    addresses: impl tokio::net::ToSocketAddrs,
) -> (tokio::net::TcpListener, std::net::SocketAddr) {
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind(addresses))
        .unwrap_or_else(|error| startup_failure(&format!("{LISTEN}={listen:?}: {error}")));
    let addr = listener.local_addr().unwrap_or_else(|error| {
        startup_failure(&format!("the bound address of {listen:?}: {error}"))
    });
    (listener, addr)
}

fn standalone_write_policy<R>(
    service: GrainService<R>,
    allow_unauthenticated_writes: bool,
) -> GrainService<R> {
    if allow_unauthenticated_writes {
        tracing::warn!(
            variable = ENV_ALLOW_UNAUTHENTICATED_WRITES,
            "storage writes are admitted from every TLS peer without authentication"
        );
        service
    } else {
        tracing::info!(
            variable = ENV_ALLOW_UNAUTHENTICATED_WRITES,
            "standalone read-only policy refuses storage writes without an authority"
        );
        service.with_read_only()
    }
}

type OriginStore<S> = ObservedStore<GranaryStore<S>>;

impl Standalone {
    /// Verifies the configured shield, then serves through the selected store.
    fn run<L: granary_net::accept::Listener, S: object_store::ObjectStore>(
        self,
        shield: Option<Shield>,
        origin: OriginStore<S>,
        deadline: Option<Duration>,
        workers: usize,
        signalled: impl std::future::Future<Output = ()> + Send,
        bind: impl FnOnce(&tokio::runtime::Runtime, &str) -> (L, std::net::SocketAddr),
    ) -> ! {
        if let Some(shield) = shield {
            let mut signalled = std::pin::pin!(signalled);
            let Some(store) = shield
                .build(&self.runtime, origin, signalled.as_mut())
                .unwrap_or_else(|reason| startup_failure(&reason))
            else {
                // Verification was canceled before serving, so there is no drain
                // or wire snapshot.
                std::process::exit(granary_server::EXIT_DRAINED);
            };
            let store = Arc::new(store);
            let service = GrainService::with_deadline(store.clone(), BASE, workers, deadline)
                .with_bin_range_pieces();
            self.serve(service, signalled, Some(store), bind);
        }
        let service = GrainService::with_deadline(Arc::new(origin), BASE, workers, deadline)
            .with_bin_range_pieces()
            .with_remote_uploads(self.remote_uploads);
        self.serve(
            service,
            signalled,
            None::<Arc<ShieldedStore<OriginStore<S>>>>,
            bind,
        );
    }

    /// Serves a standalone store and retains the shield for shutdown reporting.
    fn serve<
        R: RootStore + BinStore + 'static,
        L: granary_net::accept::Listener,
        B: Send + Sync + 'static,
    >(
        self,
        service: GrainService<R>,
        signalled: impl std::future::Future<Output = ()> + Send,
        shield: Option<Arc<ShieldedStore<B>>>,
        bind: impl FnOnce(&tokio::runtime::Runtime, &str) -> (L, std::net::SocketAddr),
    ) -> ! {
        let service = standalone_write_policy(service, self.allow_unauthenticated_writes);
        let shielded = shield.is_some();
        let wire_env = if shielded {
            self.shield_wire_env
        } else {
            wire_snapshot_env()
        };
        let (listener, addr) = bind(&self.runtime, &self.listen);
        let mut service = service.with_capture(self.capture);
        let mut accept = AcceptConfig::default();
        let mut export = self.export;
        if let Some(export) = &export {
            service = export.with_metrics(service, &mut accept);
        }
        let wire_handle = service.wire_bytes();
        let mut signalled = std::pin::pin!(signalled);
        // If the shielded post-bind readiness check observes shutdown, exit
        // before drain and snapshot. Plain serving hands shutdown to the
        // accept loop.
        if shielded && self.runtime.block_on(shutdown_is_ready(signalled.as_mut())) {
            std::process::exit(granary_server::EXIT_DRAINED);
        }
        self.grant_host.ready(addr);
        if let Some(export) = &mut export {
            export.ready(wire_handle.clone(), accept.clone(), shield.clone());
        }

        // Stop writes before the trigger resolves and the accept loop
        // begins its bounded drain.
        let draining = service.draining();
        let trigger = async move {
            if let Some(store) = shield {
                shield_stats::until_shutdown(signalled, store).await;
            } else {
                signalled.await;
            }
            drop(export);
            draining.begin();
        };

        let wire_snapshot = wire_env.map(|(path, run_id, role)| WireSnapshotRequest {
            path: PathBuf::from(path),
            run_id,
            role,
            listen_addr: addr.to_string(),
            handle: wire_handle,
        });

        serve_and_exit(
            self.runtime,
            listener,
            self.tls,
            service,
            accept,
            trigger,
            wire_snapshot,
        )
    }
}

/// Check for shutdown after shield verification and binding. A pending trigger stays armed.
async fn shutdown_is_ready(
    mut signalled: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) -> bool {
    std::future::poll_fn(|cx| Poll::Ready(signalled.as_mut().poll(cx).is_ready())).await
}

/// Runs blocking startup work on a thread of its own until it finishes or
/// shutdown is requested. `None` means shutdown came first. The thread is
/// detached, so stalled work never delays the caller.
///
/// The thread is not taken from the runtime's blocking pool: the pool can
/// leave work queued without an error when the system refuses it a thread.
///
/// # Errors
/// The thread could not be started, or the work panicked.
///
/// # Cancellation safety
/// Dropping this future does not cancel work that has started.
async fn run_unless_shutdown<T: Send + 'static>(
    worker: std::thread::Builder,
    signalled: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    work: impl FnOnce() -> T + Send + 'static,
) -> std::io::Result<Option<T>> {
    let (report, result) = tokio::sync::oneshot::channel();
    let _detached = worker.spawn(move || {
        let _ = report.send(work());
    })?;
    match race::race(signalled, std::pin::pin!(result)).await {
        race::Raced::First(()) => Ok(None),
        race::Raced::Second(finished) => finished
            .map(Some)
            .map_err(|_| std::io::Error::other("the worker stopped before reporting a result")),
    }
}

/// How long readiness waits for the whole startup maintenance pass. A pass
/// over many volumes may take longer; it then finishes beside serving.
const STARTUP_MAINTENANCE_WAIT: Duration = Duration::from_secs(2);

/// Run enrollment and retention maintenance at startup and every minute.
/// Bound the wait for readiness. The returned future finishes any pending
/// startup pass before starting the timer, so passes never overlap.
///
/// # Cancellation safety
/// Dropping either future abandons its unfinished pass. A worker can still
/// complete a mutation it has accepted. Dropping the startup future while
/// it is pending also skips its readiness callback.
async fn intent_maintenance<'a, R>(
    service: &'a GrainService<R>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    grant_host: &granary_server::DebugGrantHost,
    addr: std::net::SocketAddr,
    ready: &mut dyn FnMut(),
) -> impl std::future::Future<Output = ()> + use<'a, R> {
    // Only the wait expires: the same pass is polled on beside serving. A
    // closed shutdown channel skips readiness too, as `forward` treats it as
    // shutdown.
    let mut first = Box::pin(service.maintain_intents());
    let mut pending = None;
    let wait = tokio::time::timeout(STARTUP_MAINTENANCE_WAIT, first.as_mut());
    if let race::Raced::Second(result) = race::race(
        std::pin::pin!(shutdown.wait_for(|stop| *stop)),
        std::pin::pin!(wait),
    )
    .await
    {
        if result.is_err() {
            tracing::warn!(event = "intent_maintenance_timeout");
            pending = Some(first);
        }
        grant_host.ready(addr);
        ready();
    }
    async move {
        if let Some(first) = pending {
            let _result = first.await;
        }
        let mut interval = tokio::time::interval(Duration::from_mins(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await; // skip the immediate tick
        loop {
            interval.tick().await;
            if *shutdown.borrow() {
                break;
            }
            let _result = service.maintain_intents().await;
        }
    }
}

/// Run the command line and exit with its code. Local support diagnostics
/// use the bounded final reporter; the other verbs own their standard streams.
fn command_line(args: &[std::ffi::OsString]) -> ! {
    if args.first().is_some_and(|arg| arg == "demo") {
        if args.len() != 1 {
            if matches!(args, [_, option] if option == "--help") {
                if let Err(error) = write_demo_output(demo::USAGE) {
                    startup_failure(&format!("demo help: {error}"));
                }
                std::process::exit(0);
            }
            report_bounded(demo::USAGE.to_owned());
            std::process::exit(granary_server::EXIT_USAGE);
        }
        match demo::run() {
            Ok(never) => match never {},
            Err(error) => startup_failure(&format!("demo: {error}")),
        }
    }
    let (code, diagnostic) = command_line_code(
        args,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    );
    if let Some(diagnostic) = diagnostic.filter(|text| !text.is_empty()) {
        report_bounded(diagnostic);
    }
    std::process::exit(code)
}

/// Write the demo's CLI output before serving starts.
fn write_demo_output(text: &str) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()
}

/// Dispatch commands before default serving configuration or runtime setup.
/// Support diagnostics are returned for bounded final reporting. Other
/// commands write directly to the supplied streams.
fn command_line_code(
    args: &[std::ffi::OsString],
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> (i32, Option<String>) {
    if let Some((word, information)) = command_line_information(args) {
        if args.len() != 1 {
            let _reported = write!(
                err,
                "{word} takes no arguments, so run granary-server {word}\n{COMMAND_LINE_USAGE}"
            );
            return (EXIT_USAGE, None);
        }
        return (write_information(information, out, err), None);
    }
    match args.first().and_then(|arg| arg.to_str()) {
        Some("serve") => {
            let _reported = write!(
                err,
                "serve takes no arguments, so run granary-server serve\n{COMMAND_LINE_USAGE}"
            );
            (EXIT_USAGE, None)
        }
        Some("support-export") => {
            let mut diagnostic = Vec::new();
            let code =
                granary_server::run_support_export_command_line(args, &WallClock, &mut diagnostic);
            (
                code,
                Some(String::from_utf8_lossy(&diagnostic).into_owned()),
            )
        }
        Some("initialise" | "init" | "initialize" | "unfence") => (
            granary_server::run_lifecycle_command_line(
                args,
                &mut OsSecureRandom::new(),
                granary_server::host_boot_start,
                || host_boot_id().map_err(std::io::Error::other),
                out,
                err,
            ),
            None,
        ),
        Some("debug-grant") => (
            run_debug_grant_command_line(args, &WallClock, out, err),
            None,
        ),
        _ => (
            run_command_line(args, &mut OsSecureRandom::new(), out, err),
            None,
        ),
    }
}

/// Returns the first word and its reply when it selects top-level help or version.
fn command_line_information(args: &[std::ffi::OsString]) -> Option<(&str, &'static str)> {
    let word = args.first()?.to_str()?;
    let information = match word {
        "--help" | "-h" => COMMAND_LINE_USAGE,
        "--version" | "-V" | "version" => {
            concat!("granary-server ", env!("CARGO_PKG_VERSION"), "\n")
        }
        _ => return None,
    };
    Some((word, information))
}

/// Writes help or version to stdout and treats an early pipe closure as success.
fn write_information(
    text: &str,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> i32 {
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => EXIT_VERB_DONE,
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => EXIT_VERB_DONE,
        Err(error) => {
            let _reported = writeln!(err, "granary-server: cannot write stdout: {error}");
            EXIT_IO_FAILED
        }
    }
}

/// Read a required variable, or refuse to start naming it.
fn required(name: &str) -> String {
    match std::env::var(name) {
        Ok(value) => value,
        Err(error) => startup_failure(&format!("{name}: {error}")),
    }
}

/// The certificate CHAIN, every certificate in the file.
///
/// `pem_file_iter(…).collect()` and deliberately not `from_pem_file`: on
/// a multi-certificate file the latter succeeds and yields exactly ONE
/// certificate, so an intermediate would be dropped with no error
/// anywhere and the failure would surface as clients that cannot build a
/// path.
fn certificate_chain(path: &str) -> Vec<CertificateDer<'static>> {
    certificate_chain_for(std::path::Path::new(path), TLS_CERT)
}

#[expect(
    clippy::unnecessary_debug_formatting,
    reason = "escape arbitrary path bytes in startup diagnostics"
)]
fn certificate_chain_for(path: &std::path::Path, variable: &str) -> Vec<CertificateDer<'static>> {
    let entries = match CertificateDer::pem_file_iter(path) {
        Ok(entries) => entries,
        Err(error) => startup_failure(&format!("{variable}={path:?}: {error}")),
    };
    match entries.collect() {
        Ok(chain) => chain,
        Err(error) => startup_failure(&format!("{variable}={path:?}: {error}")),
    }
}

/// The private key: the FIRST key section in the file.
///
/// Which key encodings are accepted is `PrivateKeyDer::from_pem_file`'s
/// business, not a `GranaryFS` contract — whatever it reads is what works
/// here, and rustls decides usability when the configuration is built.
fn private_key(path: &str) -> PrivateKeyDer<'static> {
    match PrivateKeyDer::from_pem_file(path) {
        Ok(key) => key,
        Err(error) => startup_failure(&format!("{TLS_KEY}={path:?}: {error}")),
    }
}

/// Refuse to start, saying why.
///
/// **The reason is written DIRECTLY to stderr, and deliberately NOT
/// through `tracing`.** The subscriber's writer is the lossy sink, which
/// hands each line to a bounded channel drained by a background thread —
/// and the `std::process::exit` below kills that thread with the
/// process, so a line still queued at exit is never written at all.
/// Measured on this binary refusing an unknown `GRANARY_STORE`: 200
/// spawns run sixteen at a time lost the reason on 144 of them, and the
/// same shape on the earlier `required` refusal lost 95. Serially on an
/// idle machine the loss is about one spawn in two hundred — which is
/// the worse number, because it is small enough to be dismissed as a
/// flake by whoever meets it.
///
/// **That measurement has a runnable counterpart**, and it needs one:
/// the single-spawn process row passed 20/20 with this function
/// reverted to `tracing::error!`, so the suite could not see the
/// regression at all. `every_startup_refusal_carries_its_reason_under_
/// parallel_spawns` in `tests/shipped_store_config.rs` races
/// thirty-two refusals and asserts the reason on every one; with the
/// revert applied it lost 11, 23 and 23 of 32 on three consecutive
/// runs.
///
/// **SHUTDOWN observability remains the exit CODE.**
/// It must not depend on a blocking log, and
/// `serve`'s deadline-expiry path keeps exactly the behaviour it has.
/// The asymmetry is the whole justification: shutdown has DISTINCT exit
/// codes carrying the outcome, whereas every startup failure exits the
/// same [`EXIT_STARTUP_FAILED`], so on this path the reason string is
/// the only discriminator there is. An operator holding exit `2` and an
/// empty stderr cannot tell which variable is wrong.
///
/// Losing the JSON structure on this one line is the accepted cost: the
/// process never served, so there is no request to correlate it with,
/// and an operator reading why a server would not boot is reading
/// stderr.
///
/// [`report_bounded`] limits the wait for stderr so a full pipe cannot
/// keep a failed startup from reaching the exit below.
fn startup_failure(reason: &str) -> ! {
    report_bounded(format!("startup failed: {reason}\n"));
    std::process::exit(EXIT_STARTUP_FAILED)
}

/// The production Clock seam; consumers never read wall time themselves.
struct WallClock;

impl Clock for WallClock {
    #[expect(
        clippy::disallowed_methods,
        reason = "the Clock seam's production wall-time read"
    )]
    fn now(&self) -> Timestamp {
        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => Timestamp {
                secs: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                nanos: d.subsec_nanos(),
            },
            Err(e) => {
                let d = e.duration();
                let whole = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
                if d.subsec_nanos() == 0 {
                    Timestamp {
                        secs: -whole,
                        nanos: 0,
                    }
                } else {
                    Timestamp {
                        secs: (-whole).saturating_sub(1),
                        nanos: 1_000_000_000 - d.subsec_nanos(),
                    }
                }
            }
        }
    }
}

struct TimerPause;
impl Pause for TimerPause {
    #[expect(
        clippy::disallowed_methods,
        reason = "the Pause seam's production timer implementation"
    )]
    async fn pause(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

#[cfg(test)]
mod support_dispatch_tests;

#[cfg(test)]
mod lifecycle_dispatch_tests;

#[cfg(test)]
mod intent_maintenance_tests;

#[cfg(test)]
mod unauthenticated_writes_tests;

#[cfg(test)]
#[path = "tests.rs"]
mod startup_log_tests;
