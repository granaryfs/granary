// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

#![cfg(test)]

use super::*;
use crate::scratch::scratch;
use granary_core::enrollment::{ClientSpkiDigest, TenantName};
use granary_core::root::VolumeName;
use granary_core::runmarker::BootId;
use granary_server::{ControlsConfig, RunEnd, VerbOptions};
use granary_sim::rng::Rng;
use granary_sim::secure_random::SeededSecureRandom;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Mutex;
use tracing::instrument::WithSubscriber as _;

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Captured {
    /// Returns the log in emission order, including the readiness message.
    fn output(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// Selects structured events by their exact event field.
    fn events(&self, event: &str) -> Vec<String> {
        self.output()
            .lines()
            .filter(|line| line.contains(&format!("event=\"{event}\"")))
            .map(str::to_owned)
            .collect()
    }

    /// Selects the per-volume failure events.
    fn lines(&self) -> Vec<String> {
        self.events("intent_maintenance_failed")
    }
}

#[tokio::test]
async fn split_round1_maintenance_reports_every_failing_volume() {
    maintenance_schedule(Schedule::Failing).await;
}

#[tokio::test]
async fn maintenance_ticks_never_initialise_fresh_or_orphan_volumes() {
    maintenance_schedule(Schedule::Normal).await;
}

#[tokio::test]
async fn stalled_startup_maintenance_allows_readiness_and_reads() {
    maintenance_schedule(Schedule::Stalled).await;
}

#[tokio::test]
async fn shutdown_during_stalled_startup_maintenance_skips_readiness() {
    maintenance_schedule(Schedule::Shutdown).await;
}

enum Schedule {
    Normal,
    Failing,
    Stopped,
    Stalled,
    Shutdown,
}

/// Drives startup and periodic maintenance against real volume snapshots.
#[expect(
    clippy::too_many_lines,
    reason = "one product schedule drives normal states, all volume failures and recovery"
)]
async fn maintenance_schedule(schedule: Schedule) {
    let failing = matches!(schedule, Schedule::Failing);
    let stalled = matches!(schedule, Schedule::Stalled | Schedule::Shutdown);
    let scratch_dir = scratch("granary-intent-maintenance");
    // The protected-directory walk refuses a symbolic link at any component.
    let dir = scratch_dir.path().canonicalize().unwrap();
    let state_dir = dir.join("state");
    let enrollment_dir = dir.join("enrollment");
    for path in [&state_dir, &enrollment_dir] {
        std::fs::create_dir(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    granary_server::mint(
        &enrollment_dir,
        VerbOptions {
            accept_unsupported_filesystem: true,
        },
        &TenantName::parse("test").unwrap(),
        ClientSpkiDigest::from_bytes([1; 32]),
        &mut SeededSecureRandom::from_key([1; 32]),
    )
    .unwrap();
    let reader = EnrollmentReader::open(&enrollment_dir, true).unwrap();
    let key = *granary_store::crypto::SigningKey::from_seed(&[7; 32])
        .unwrap()
        .public_key();
    let mut config = config::authority::AuthorityConfig {
        authority_profile: config::authority::AuthorityProfile::SingleProcess,
        state_dir: state_dir.clone(),
        enrollment_dir: enrollment_dir.clone(),
        client_ca: dir.join("unused-ca"),
        volumes: ["vol-a", "vol-b", "vol-c"]
            .map(|name| (VolumeName::new(name.to_owned()).unwrap(), vec![key]))
            .into_iter()
            .collect(),
        accept_unsupported_filesystem: true,
        controls: ControlsConfig::default(),
    };
    // Explicit offline creation leaves an orphan when its log is lost.
    let args = [
        "initialise".into(),
        "--state-dir".into(),
        state_dir.as_os_str().to_owned(),
        "--volume".into(),
        "vol-c".into(),
        "--accept-unsupported-filesystem".into(),
    ];
    #[expect(
        clippy::disallowed_methods,
        reason = "offline CLI owns its runtime on a blocking thread"
    )]
    let created = tokio::task::spawn_blocking(move || {
        granary_server::run_lifecycle_command_line(
            &args,
            &mut SeededSecureRandom::from_key([3; 32]),
            || Ok(0),
            || Ok(BootId::from_bytes([1; 16])),
            &mut Vec::new(),
            &mut Vec::new(),
        )
    })
    .await
    .unwrap();
    assert_eq!(created, 0);
    std::fs::remove_file(state_dir.join("vol-c.log")).unwrap();
    let orphan = std::fs::read(state_dir.join("vol-c.intent")).unwrap();
    let log = FileLog::new(&state_dir, true).unwrap();
    if stalled {
        // This skip witnesses successful enrollment in the same poll that
        // submits maintenance for vol-a, the next volume in sorted order.
        config
            .volumes
            .insert(VolumeName::new("vol-0".into()).unwrap(), vec![key]);
    }
    if failing {
        use granary_core::decisionlog::DecisionLog as _;
        let damaged = VolumeName::new("vol-d".into()).unwrap();
        log.initialise(&granary_core::authlog::encode_envelope(
            &granary_core::authlog::Envelope::new(
                damaged.clone(),
                granary_core::authlog::Epoch::from_bytes([8; 16]),
            ),
        ))
        .await
        .unwrap();
        config.volumes.insert(damaged, vec![key]);
        // A configuration/worker disagreement must retain its distinct token.
        config
            .volumes
            .insert(VolumeName::new("vol-e".into()).unwrap(), vec![key]);
    }
    let store = Arc::new(GranaryStore::new(Arc::new(
        object_store::memory::InMemory::new(),
    )));
    let volumes = config
        .volumes
        .keys()
        .filter(|volume| volume.as_str() != "vol-e")
        .map(|volume| {
            VolumeConfig::new(volume.clone(), TrustedKeys::new([key]).unwrap())
                .with_intents(log.intent_store())
        })
        .collect();
    let (handle, driver) = granary_server::start(
        AuthorityParts {
            admission: granary_server::Admission::unavailable(),
            log,
            store: GranaryStore::new(Arc::new(object_store::memory::InMemory::new())),
            clock: WallClock,
            rng: Rng::seeded(1, 1),
            secure_random: SeededSecureRandom::from_key([2; 32]),
            pause: TimerPause,
        },
        BootId::from_bytes([1; 16]),
        volumes,
    )
    .await
    .unwrap();
    let service = GrainService::new(store.clone(), "", 1).with_authority_writes(
        reader.clone(),
        Arc::new(PrincipalControls::new(config.controls, Arc::new(WallClock))),
        Arc::new(granary_server::refusals::RefusalCounters::default()),
        &config,
        handle.clone(),
    );
    let mut driver = Box::pin(driver.run());
    let volume = VolumeName::new("vol-a".into()).unwrap();
    match race::race(std::pin::pin!(handle.initialise(&volume)), driver.as_mut()).await {
        race::Raced::First(result) => result.unwrap(),
        race::Raced::Second(end) => panic!("driver ended during initialise: {end:?}"),
    };
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let set = enrollment_dir.join("ENROLLMENT");
    let saved = std::fs::read(&set).unwrap();
    let healthy_path = state_dir.join("vol-a.intent");
    let healthy = std::fs::read(&healthy_path).unwrap();
    let (shutdown, receiver) = tokio::sync::watch::channel(false);
    let host =
        granary_server::DebugGrantHost::new(&mut SeededSecureRandom::from_key([4; 32])).unwrap();
    let ready_calls = std::cell::Cell::new(0);
    let mut ready = || ready_calls.set(ready_calls.get() + 1);
    let startup = intent_maintenance(
        &service,
        receiver,
        &host,
        tests::BOUND_ADDR.into(),
        &mut ready,
    )
    .with_subscriber(subscriber.clone());
    tokio::pin!(startup);
    let mut tasks = tokio::task::JoinSet::new();
    let skipped = 2 + usize::from(stalled);
    let maintenance = if stalled {
        // Hold the driver after initialise so vol-a cannot reply.
        drive_until(startup.as_mut(), "startup enrollment", || {
            captured.events("intent_maintenance_uninitialised").len() == 1
        })
        .await;
        assert!(!captured.output().contains("listening"));
        if matches!(schedule, Schedule::Shutdown) {
            shutdown.send(true).unwrap();
        } else {
            tick(STARTUP_MAINTENANCE_WAIT).await;
        }
        tokio::time::timeout(Duration::from_secs(1), startup)
            .await
            .expect("startup still waiting for a stalled volume")
    } else {
        match race::race(startup, driver.as_mut()).await {
            race::Raced::First(maintenance) => maintenance,
            race::Raced::Second(end) => panic!("driver ended during startup: {end:?}"),
        }
    }
    .with_subscriber(subscriber.clone());
    assert_eq!(
        ready_calls.get(),
        usize::from(!matches!(schedule, Schedule::Shutdown))
    );
    tokio::pin!(maintenance);
    let sequence = reader.snapshot().sequence;
    if matches!(schedule, Schedule::Stalled) {
        assert!(captured.output().contains("listening"));
        let bytes = b"independent metadata";
        let id = granary_core::hash::GrainId::of(bytes);
        store.put_meta("vol-b", &id, bytes.to_vec()).await.unwrap();
        let request = hyper::Request::get(format!("/volume/vol-b/meta/{id}"))
            .header(hyper::header::HOST, "localhost")
            .body(http_body_util::Full::default())
            .unwrap();
        let read = async {
            // Allow time for two more passes while the first reply is outstanding.
            tick(Duration::from_mins(2)).await;
            tests::through(service.clone(), request).await
        };
        let response = match race::race(maintenance.as_mut(), std::pin::pin!(read)).await {
            race::Raced::First(()) => panic!("maintenance stopped while serving"),
            race::Raced::Second(response) => response.unwrap(),
        };
        assert_eq!(response.status(), hyper::StatusCode::OK);
        assert_eq!(response.body().as_ref(), bytes);
        assert_eq!(std::fs::read(&healthy_path).unwrap(), healthy);
    }
    #[expect(clippy::disallowed_methods, reason = "drive the real authority worker")]
    tasks.spawn(driver);
    let stop = async {
        assert_eq!(handle.stop().await, RunEnd::Stopped);
        assert_eq!(tasks.join_next().await.unwrap().unwrap(), RunEnd::Stopped);
    };
    if matches!(schedule, Schedule::Shutdown) {
        assert!(!captured.output().contains("listening"));
        assert!(captured.events("intent_maintenance_timeout").is_empty());
        stop.await;
        return;
    }
    let output = captured.output();
    let (before_ready, _) = output
        .split_once("listening")
        .expect("readiness announcement");
    if stalled {
        assert!(before_ready.contains("intent_maintenance_timeout"));
        drive_until(maintenance.as_mut(), "resumed startup pass", || {
            captured.events("intent_maintenance_uninitialised").len() == skipped
        })
        .await;
        assert_eq!(
            reader.snapshot().sequence,
            sequence,
            "startup pass restarted"
        );
    } else {
        assert!(before_ready.contains("volume=\"vol-c\""));
        if failing {
            assert!(before_ready.contains("volume=\"vol-e\""));
        }
    }
    assert_eq!(
        captured.events("intent_maintenance_timeout").len(),
        usize::from(stalled)
    );
    let failures = usize::from(failing) * 2;
    assert_eq!(captured.lines().len(), failures);
    if failing {
        assert!(captured.lines()[0].contains("volume=\"vol-d\""));
        assert!(captured.lines()[0].contains("reason=\"unavailable\""));
        assert!(captured.lines()[1].contains("volume=\"vol-e\""));
        assert!(captured.lines()[1].contains("reason=\"unknown-volume\""));
    }
    let normal = captured.events("intent_maintenance_uninitialised");
    assert_eq!(normal.len(), skipped);
    assert!(normal.iter().any(|line| line.contains("volume=\"vol-b\"")));
    assert!(normal.iter().any(|line| line.contains("volume=\"vol-c\"")));
    if matches!(schedule, Schedule::Stopped) {
        stop.await;
        assert_eq!(
            service
                .maintain_intents()
                .with_subscriber(subscriber.clone())
                .await,
            Err(granary_server::ErrorToken::Stopped)
        );
        let failures = captured.lines();
        assert_eq!(failures.len(), 3);
        for name in ["vol-a", "vol-b", "vol-c"] {
            assert!(
                failures
                    .iter()
                    .any(|line| line.contains(&format!("volume=\"{name}\""))
                        && line.contains("reason=\"stopped\""))
            );
        }
        return;
    }
    assert_ne!(
        std::fs::read(&healthy_path).unwrap(),
        healthy,
        "healthy enrollment must progress despite unavailable volumes"
    );
    let unchanged = || {
        assert!(!state_dir.join("vol-b.log").exists());
        assert!(!state_dir.join("vol-b.intent").exists());
        assert!(!state_dir.join("vol-c.log").exists());
        assert_eq!(
            std::fs::read(state_dir.join("vol-c.intent")).unwrap(),
            orphan
        );
    };
    unchanged();
    std::future::poll_fn(|cx| {
        assert!(maintenance.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    #[expect(
        clippy::disallowed_methods,
        reason = "register the immediate timer tick"
    )]
    tokio::time::sleep(Duration::from_millis(10)).await;
    std::future::poll_fn(|cx| {
        assert!(maintenance.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    std::fs::write(&set, b"corrupt enrollment").unwrap();
    tick(Duration::from_mins(1)).await;
    drive_until(maintenance.as_mut(), "failed enrollment", || {
        captured.lines().len() == failures + 1
    })
    .await;
    unchanged();
    std::fs::write(&set, &saved).unwrap();
    let (new, _) = granary_server::mint(
        &enrollment_dir,
        VerbOptions {
            accept_unsupported_filesystem: true,
        },
        &TenantName::parse("test").unwrap(),
        ClientSpkiDigest::from_bytes([9; 32]),
        &mut SeededSecureRandom::from_key([9; 32]),
    )
    .unwrap();
    let before = std::fs::read(&healthy_path).unwrap();
    tick(Duration::from_mins(1)).await;
    drive_until(maintenance.as_mut(), "restored enrollment", || {
        std::fs::read(&healthy_path).unwrap() != before
            && captured.lines().len() == failures * 2 + 1
    })
    .await;
    unchanged();
    assert_ne!(std::fs::read(&healthy_path).unwrap(), before);
    // Repeated normal passes stay silent and preserve the orphan bytes.
    service
        .maintain_intents()
        .with_subscriber(subscriber.clone())
        .await
        .ok();
    assert_eq!(
        captured.events("intent_maintenance_uninitialised").len(),
        skipped
    );
    unchanged();
    handle
        .initialise(&VolumeName::new("vol-b".into()).unwrap())
        .await
        .unwrap();
    handle
        .initialise(&VolumeName::new("vol-c".into()).unwrap())
        .await
        .unwrap();
    let created = state_dir.join("vol-b.intent");
    let empty = std::fs::read(&created).unwrap();
    tick(Duration::from_mins(1)).await;
    drive_until(
        maintenance.as_mut(),
        "maintenance after explicit initialise",
        || std::fs::read(&created).unwrap() != empty && captured.lines().len() == failures * 4 + 1,
    )
    .await;
    assert_eq!(captured.lines().len(), failures * 4 + 1);
    assert_eq!(
        captured.events("intent_maintenance_uninitialised").len(),
        skipped
    );
    // Readback for the newly enrolled principal proves the maintenance population.
    let read = handle
        .intent(
            &VolumeName::new("vol-b".into()).unwrap(),
            new,
            granary_server::IntentOperation::Readback,
            Vec::new(),
        )
        .await;
    assert_eq!(read.status().as_u16(), 200);
    assert!(captured.lines()[failures].contains("reason=\"enrollment-unavailable\""));
    assert!(
        captured
            .lines()
            .iter()
            .all(|line| !line.contains("provision="))
    );
    shutdown.send(true).unwrap();
    tick(Duration::from_mins(1)).await;
    maintenance.await;
    stop.await;
}

#[tokio::test]
async fn split_round1_maintenance_does_not_hide_stopped_uninitialised_volumes() {
    maintenance_schedule(Schedule::Stopped).await;
}

/// Advances the runtime clock without pausing subsequent filesystem work.
async fn tick(gap: Duration) {
    tokio::time::pause();
    tokio::time::advance(gap).await;
    tokio::time::resume();
}

/// Polls maintenance until the observation holds, rejecting premature completion.
async fn drive_until<F: std::future::Future>(
    mut maintenance: std::pin::Pin<&mut F>,
    phase: &str,
    done: impl Fn() -> bool,
) {
    let driven = tokio::time::timeout(Duration::from_secs(5), async {
        while !done() {
            std::future::poll_fn(|cx| {
                assert!(maintenance.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        driven.is_ok(),
        "intent maintenance did not reach the expected state: {phase}"
    );
}
