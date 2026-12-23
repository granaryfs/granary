// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt as _;
use std::sync::Arc;

use granary_store::backend::GranaryStore;
use granary_store::shield::ShieldMode;
use object_store::ObjectStoreExt as _;
use object_store::limit::LimitStore;
use object_store::memory::InMemory;

use super::super::{ENV_STORE, STORE_MEMORY, STORE_S3};
use super::fixture as release;
use super::*;

#[path = "../../../tests/fixtures/shield_config.rs"]
mod shield_config;
use shield_config::{REQUIRED_SHIELD_PARAMETERS, shield_env};

pub(super) fn configured(
    mode: &str,
    root: GrainId,
    overrides: &[(&str, Option<OsString>)],
    authority: bool,
    writable: bool,
) -> Result<Option<Shield>, String> {
    let defaults = shield_env(mode, root, 1024);
    parse(
        &|name| {
            if let Some((_, value)) = overrides.iter().find(|(var, _)| *var == name) {
                return value.clone();
            }
            if name == ENV_STORE {
                return Some(STORE_S3.into());
            }
            defaults
                .iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| OsString::from(value))
        },
        authority,
        writable,
    )
}

#[test]
fn shield_configuration_parses_both_copy_modes() {
    let expected = GrainId::of(b"root");
    for (mode, shield_mode, retained) in [
        ("collapse", ShieldMode::Collapse, 0),
        ("retain", ShieldMode::Retain, 768),
    ] {
        let retention = (retained != 0).then(|| OsString::from(retained.to_string()));
        let config = configured(
            mode,
            expected,
            &[(ENV_SHIELD_RETAIN_BYTES, retention)],
            false,
            false,
        )
        .unwrap_or_else(|error| panic!("{error}"))
        .unwrap_or_else(|| panic!("{mode} did not enable a shield"));
        assert_eq!(config.volume.as_str(), release::VOLUME);
        assert_eq!(config.seq, 1);
        assert_eq!(config.keys.len(), 1);
        assert_eq!(config.expected_root, expected);
        assert_eq!(config.ceiling_bytes, 1024);
        assert_eq!(config.max_work, 100);
        assert_eq!(config.limits.mode, shield_mode);
        assert_eq!(config.limits.retain_max_bytes, retained);
    }
}

#[test]
fn shield_configuration_refuses_missing_or_stray_values() {
    let root = GrainId::of(b"root");
    for name in REQUIRED_SHIELD_PARAMETERS {
        let result = configured("collapse", root, &[(name, None)], false, false);
        assert!(
            matches!(result, Err(ref error) if error.contains(name)),
            "{name}: {result:?}"
        );
    }
    let result = configured("retain", root, &[], false, false);
    assert!(
        matches!(result, Err(ref error) if error.contains(ENV_SHIELD_RETAIN_BYTES)),
        "{result:?}"
    );
    for name in REQUIRED_SHIELD_PARAMETERS
        .into_iter()
        .chain([ENV_SHIELD_RETAIN_BYTES])
    {
        assert!(
            PARAMETERS.contains(&name),
            "{name} is missing from PARAMETERS"
        );
    }
    for name in PARAMETERS {
        let result = parse(
            &|var| (var == name).then(|| OsString::from("set")),
            false,
            false,
        );
        assert!(
            matches!(result, Err(ref error) if error == &format!("{name} is set without {ENV_SHIELD}")),
            "{name}: {result:?}",
        );
    }
}

#[test]
fn an_empty_shield_mode_is_refused_without_other_shield_settings() {
    let result = parse(
        &|name| match name {
            ENV_STORE => Some(STORE_S3.into()),
            ENV_SHIELD => Some(OsString::new()),
            _ => None,
        },
        false,
        false,
    );
    assert!(
        matches!(result, Err(ref error) if error == "GRANARY_SHIELD: expected `collapse` or `retain`"),
        "{result:?}"
    );
}

#[test]
fn shield_configuration_refuses_malformed_or_contradictory_values() {
    let root = GrainId::of(b"root");
    for (mode, name, value) in [
        ("collapse", ENV_SHIELD, "length-only"),
        ("collapse", ENV_SHIELD_PUBLISHER_KEYS, ""),
        ("collapse", ENV_SHIELD_PUBLISHER_KEYS, "private-key"),
        ("collapse", ENV_SHIELD_EXPECT_ROOT, "abc123"),
        ("collapse", ENV_SHIELD_RETAIN_BYTES, ""),
        ("collapse", ENV_SHIELD_RETAIN_BYTES, "1"),
        ("retain", ENV_SHIELD_RETAIN_BYTES, "1025"),
    ] {
        let result = configured(mode, root, &[(name, Some(value.into()))], false, false);
        assert!(
            matches!(result, Err(ref error) if error.contains(name)),
            "{name}: {result:?}"
        );
    }
}

#[test]
fn shield_delivery_pin_cap_is_off_unless_set() {
    let root = GrainId::of(b"root");
    let retention = Some(OsString::from("768"));
    for (mode, retain) in [("collapse", None), ("retain", retention)] {
        for (cap, expected) in [(None, 0), (Some("1"), 1), (Some("1024"), 1024)] {
            let config = configured(
                mode,
                root,
                &[
                    (ENV_SHIELD_RETAIN_BYTES, retain.clone()),
                    (ENV_SHIELD_DELIVERY_PIN_CAP_BYTES, cap.map(OsString::from)),
                ],
                false,
                false,
            )
            .unwrap_or_else(|error| panic!("{mode} {cap:?}: {error}"))
            .unwrap_or_else(|| panic!("{mode} did not enable a shield"));
            assert_eq!(config.delivery_pin_cap, expected, "{mode} {cap:?}");
        }
    }
}

#[test]
fn shield_refuses_an_invalid_delivery_pin_cap() {
    let root = GrainId::of(b"root");
    let name = ENV_SHIELD_DELIVERY_PIN_CAP_BYTES;
    let malformed = format!("{name}: expected a positive decimal integer that fits in u64");
    let above = format!("{name} must be at most {ENV_SHIELD_CEILING_BYTES}");
    let mut refused = vec![
        (OsString::from("1025"), above.clone()),
        (
            OsString::from_vec(vec![0xff]),
            format!("{name} is not valid UTF-8"),
        ),
    ];
    for value in ["", "0", "+1", "-1", " 1", "0x1", "18446744073709551616"] {
        refused.push((value.into(), malformed.clone()));
    }
    for (value, expected) in refused {
        let result = configured(
            "collapse",
            root,
            &[(name, Some(value.clone()))],
            false,
            false,
        );
        assert!(
            matches!(result, Err(ref error) if error == &expected),
            "{value:?}: {result:?}"
        );
    }
    let retained = configured(
        "retain",
        root,
        &[
            (ENV_SHIELD_RETAIN_BYTES, Some("768".into())),
            (name, Some("1025".into())),
        ],
        false,
        false,
    );
    assert!(
        matches!(retained, Err(ref error) if error == &above),
        "{retained:?}"
    );
    let stray = parse(&|var| (var == name).then(|| "1".into()), false, false);
    assert!(
        matches!(stray, Err(ref error) if error == &format!("{name} is set without {ENV_SHIELD}")),
        "{stray:?}"
    );
}

#[test]
fn shield_refuses_publisher_keys_over_the_raw_value_bound() {
    // One valid key with leading whitespace still exceeds the raw limit.
    let value = format!("{}{}", " ".repeat(8192), release::publisher_key());
    let result = configured(
        "collapse",
        GrainId::of(b"root"),
        &[(ENV_SHIELD_PUBLISHER_KEYS, Some(value.into()))],
        false,
        false,
    );
    assert!(
        matches!(result, Err(ref error) if error.contains(ENV_SHIELD_PUBLISHER_KEYS)
            && error.contains("may not exceed 8192 bytes")),
        "{result:?}"
    );
}

#[test]
fn shield_configuration_refuses_unsupported_serving_modes() {
    let root = GrainId::of(b"root");
    for (store, authority, writable, reason) in [
        (STORE_S3, true, false, ENV_AUTHORITY),
        (STORE_S3, false, true, ENV_ALLOW_UNAUTHENTICATED_WRITES),
        (STORE_MEMORY, false, false, ENV_STORE),
    ] {
        let result = configured(
            "collapse",
            root,
            &[(ENV_STORE, Some(store.into()))],
            authority,
            writable,
        );
        assert!(
            matches!(result, Err(ref error) if error.contains(ENV_SHIELD) && error.contains(reason)),
            "{result:?}",
        );
    }
}

#[test]
fn shield_startup_deadline_refuses_a_stalled_verification() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|error| panic!("{error}"));
    let (finish, stalled) = std::sync::mpsc::channel();
    let result = wait_for_verification(
        &runtime,
        Duration::from_millis(20),
        move || async move {
            // Release the worker even if the startup wait loses its timer.
            let _ = stalled.recv_timeout(Duration::from_secs(2));
            Ok(())
        },
        std::pin::pin!(std::future::pending()),
    );
    // A late worker result can also produce a timeout diagnostic.
    assert!(
        finish.send(()).is_ok(),
        "the test watchdog released verification before startup returned"
    );
    assert!(
        matches!(result, Err(ref error) if error.contains("timed out")),
        "{result:?}"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "measure the startup deadline against the paused runtime clock"
)]
fn shield_build_times_out_after_thirty_seconds() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?;
    let (origin, root, manifest) = runtime.block_on(seeded("startup-deadline"));
    let frame = runtime.block_on(release::frame(&origin, manifest))?;
    let origin = Arc::new(LimitStore::new(origin, 1));
    // An unread body holds the only origin permit throughout verification.
    let held = runtime.block_on(origin.get(&frame.location))?;
    let config = configured("collapse", root, &[], false, false)?
        .ok_or("collapse did not enable a shield")?;
    let start = {
        let _entered = runtime.enter();
        Instant::now()
    };
    let mut shutdown = pin!(async { tokio::time::sleep(Duration::from_secs(31)).await });
    let result = config.build(&runtime, ShieldOrigin::new(origin), shutdown.as_mut());
    let elapsed = {
        let _entered = runtime.enter();
        start.elapsed()
    };
    drop(held);
    assert!(
        matches!(result, Err(ref reason) if reason == "GRANARY_SHIELD: release verification timed out after 30s"),
        "{result:?}"
    );
    assert!(
        (Duration::from_secs(30)..Duration::from_secs(31)).contains(&elapsed),
        "verification returned after {elapsed:?}"
    );
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "exercise a ready result with the deadline already reached"
)]
#[tokio::test]
async fn shield_startup_deadline_refuses_a_late_ready_result() {
    let deadline = Instant::now();
    let (report, result) = oneshot::channel();
    report.send(Ok(())).unwrap();
    let result = verification_outcome(
        result,
        std::pin::pin!(std::future::pending()),
        deadline,
        STARTUP_TIMEOUT,
    )
    .await;
    assert!(
        matches!(result, Err(ref error) if error.contains("timed out")),
        "{result:?}"
    );
}

#[test]
fn shield_startup_shutdown_wins_over_a_stalled_verifier() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|error| panic!("{error}"));
    let (signal, signalled) = tokio::sync::oneshot::channel();
    let (finish, stalled) = tokio::sync::oneshot::channel();
    let mut shutdown = std::pin::pin!(async { signalled.await.unwrap() });
    let result = wait_for_verification(
        &runtime,
        Duration::from_secs(2),
        move || async move {
            signal.send(()).unwrap();
            let _ = stalled.await;
            Ok(())
        },
        shutdown.as_mut(),
    );
    let _ = finish.send(());
    assert_eq!(result, Ok(None));
}

#[expect(
    clippy::disallowed_methods,
    reason = "give the ready verifier result an unexpired runtime deadline"
)]
#[tokio::test(start_paused = true)]
async fn shield_startup_shutdown_wins_over_a_ready_verification_failure() {
    let (report, result) = oneshot::channel::<Result<(), String>>();
    report.send(Err("verification failed".into())).unwrap();
    let outcome = verification_outcome(
        result,
        std::pin::pin!(std::future::ready(())),
        Instant::now() + STARTUP_TIMEOUT,
        STARTUP_TIMEOUT,
    )
    .await;
    assert_eq!(outcome, Ok(None));
}

#[tokio::test]
async fn shield_verification_bounds_and_escapes_origin_errors() {
    let root = GrainId::of(b"root");
    let config = configured("collapse", root, &[], false, false)
        .unwrap()
        .unwrap();
    let error_text = format!(
        "origin refused\nforged line\r{}",
        "\x1b".repeat(STORE_DETAIL_MAX)
    );
    assert!(error_text.len() > STORE_DETAIL_MAX);
    let origin = crate::fake::FakeSeam::with_root_read_error(
        granary_core::rootstore::RootStoreError::Backend(error_text),
    );
    let reason = config.verify_release(origin).await.unwrap_err();
    let detail = reason
        .strip_prefix("GRANARY_SHIELD: release shield-test/1: store backend: ")
        .unwrap_or_else(|| panic!("missing origin detail: {reason}"));
    assert!(detail.starts_with(r"origin refused\nforged line\r\u{1b}"));
    assert!(
        !reason.chars().any(char::is_control),
        "raw control character in diagnostic"
    );
    assert!(
        detail.len() <= STORE_DETAIL_MAX,
        "escaped detail length: {}",
        detail.len()
    );
}

#[tokio::test]
async fn shield_requires_a_verified_release_with_the_expected_root() {
    let (origin, root, _) = seeded("identity").await;
    let stranger = super::super::tests::repeated_publisher_key(9);
    let other = GrainId::of(b"other");
    let wrong_signer = Some((ENV_SHIELD_PUBLISHER_KEYS, stranger.as_str()));
    let untrusted = "root carries no signature from a trusted key";
    let refused = [
        (root, Some((ENV_SHIELD_SEQ, "2")), "missing release root"),
        (root, wrong_signer, untrusted),
        (other, wrong_signer, untrusted),
        (other, None, ENV_SHIELD_EXPECT_ROOT),
        (
            root,
            Some((ENV_SHIELD_MAX_WORK, "1")),
            "verification work exhausted",
        ),
    ];
    let mut failures = Vec::new();
    for (root, setting, reason) in refused {
        let setting = setting.map(|(name, value)| (name, Some(value.into())));
        let config = configured("collapse", root, setting.as_slice(), false, false)
            .unwrap_or_else(|error| panic!("{error}"))
            .unwrap_or_else(|| panic!("collapse did not enable a shield"));
        let result = config
            .verify_release(GranaryStore::new(origin.clone()))
            .await;
        if !matches!(result, Err(ref error) if error.contains(reason)) {
            failures.push(reason);
        }
    }
    let config = configured("collapse", root, &[], false, false)
        .unwrap_or_else(|error| panic!("{error}"))
        .unwrap_or_else(|| panic!("collapse did not enable a shield"));
    let shield = config
        .verify_release(GranaryStore::new(origin))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let release = shield.release();
    assert_eq!(
        (
            failures,
            release.map(|(volume, seq, id)| (volume.to_owned(), seq, id))
        ),
        (vec![], Some((release::VOLUME.to_owned(), 1, root)))
    );
}

#[tokio::test]
async fn shield_reports_a_root_pin_mismatch_before_reading_binmap_metadata()
-> Result<(), Box<dyn std::error::Error>> {
    let (origin, root, _) = seeded("pin-before-binmap").await;
    let bytes = GranaryStore::new(origin)
        .get_root(release::VOLUME, 1)
        .await?
        .ok_or("published root missing")?;
    let root_only = GranaryStore::new(InMemory::new());
    root_only.put_root(release::VOLUME, 1, bytes).await?;

    let expected = GrainId::of(b"a different signed release");
    assert_ne!(expected, root);
    let config = configured("collapse", expected, &[], false, false)?
        .ok_or("collapse did not enable a shield")?;
    assert_eq!(
        config.verify_release(root_only).await.unwrap_err(),
        format!("{ENV_SHIELD_EXPECT_ROOT}: expected {expected}, verified {root}")
    );
    Ok(())
}

#[tokio::test]
async fn shield_verifies_a_release_signed_by_the_second_publisher_key()
-> Result<(), Box<dyn std::error::Error>> {
    let (origin, root, _) = seeded("second-publisher").await;
    let stranger = super::super::tests::repeated_publisher_key(9);
    let signer = release::publisher_key();
    assert_ne!(stranger, signer);
    let config = configured(
        "collapse",
        root,
        &[(
            ENV_SHIELD_PUBLISHER_KEYS,
            Some(format!("{stranger},{signer}").into()),
        )],
        false,
        false,
    )?
    .ok_or("collapse did not enable a shield")?;
    let shield = config.verify_release(GranaryStore::new(origin)).await?;
    assert_eq!(shield.release(), Some((release::VOLUME, 1, root)));
    Ok(())
}

async fn seeded(name: &str) -> (Arc<InMemory>, GrainId, GrainId) {
    let dir = crate::protected_dir::tests::scratch(name);
    let origin = Arc::new(InMemory::new());
    let seeded = release::seed(origin.clone(), &dir).await;
    std::fs::remove_dir_all(dir).unwrap_or_else(|error| panic!("{error}"));
    let (root, manifest) = seeded.unwrap_or_else(|error| panic!("{error}"));
    (origin, root, manifest)
}

#[tokio::test]
async fn shield_requires_the_manifest_bin_before_starting() -> Result<(), Box<dyn std::error::Error>>
{
    let (origin, root, manifest) = seeded("manifest").await;
    let frame = release::frame(&origin, manifest).await?;
    origin.delete(&frame.location).await?;
    let config = configured("collapse", root, &[], false, false)?
        .ok_or("collapse did not enable a shield")?;
    let reason = config
        .verify_release(GranaryStore::new(origin))
        .await
        .unwrap_err();
    assert_eq!(
        reason,
        format!(
            "{ENV_SHIELD}: release {}/1: manifest bin {}: store not-found",
            release::VOLUME,
            frame.bin
        )
    );
    Ok(())
}

#[tokio::test]
async fn shield_reports_the_missing_binmap_metadata_id() -> Result<(), Box<dyn std::error::Error>> {
    let (origin, root, _) = seeded("missing-binmap").await;
    let bytes = GranaryStore::new(origin)
        .get_root(release::VOLUME, 1)
        .await?
        .ok_or("published root missing")?;
    let id = granary_core::root::decode_root(&bytes)?.binmap_index;
    let root_only = GranaryStore::new(InMemory::new());
    root_only.put_root(release::VOLUME, 1, bytes).await?;

    let config = configured("collapse", root, &[], false, false)?
        .ok_or("collapse did not enable a shield")?;
    let reason = config.verify_release(root_only).await.unwrap_err();
    assert_eq!(
        reason,
        format!(
            "{ENV_SHIELD}: release {}/1: binmap metadata {id}: store not-found",
            release::VOLUME,
        )
    );
    Ok(())
}

#[tokio::test]
async fn configured_collapse_shares_a_pending_fill_without_retaining_it()
-> Result<(), Box<dyn std::error::Error>> {
    let (origin, root, _) = seeded("collapse").await;
    let frame = release::frame(&origin, GrainId::of(release::CONTENT)).await?;
    let origin = Arc::new(LimitStore::new(origin, 1));
    let config = configured("collapse", root, &[], false, false)?
        .ok_or("collapse did not enable a shield")?;
    let store = config
        .verify_release(GranaryStore::new(origin.clone()))
        .await?;
    let held = origin.get(&frame.location).await?;
    let read = || store.get_bin_range_body(frame.bin.digest(), frame.offset, frame.len);
    let mut first = pin!(read());
    let mut second = pin!(read());
    std::future::poll_fn(|cx| {
        assert!(first.as_mut().poll(cx).is_pending());
        assert!(second.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    let pending = store.stats();
    assert_eq!((pending.origin_reads(), pending.active_waiters()), (1, 1));
    drop(held);
    for delivery in [first.await?, second.await?] {
        assert!(matches!(delivery.try_into_pin(), Err(bytes) if bytes == frame.bytes));
    }
    assert_eq!(store.stats().origin_reads(), 1);
    assert!(matches!(read().await?.try_into_pin(), Err(bytes) if bytes == frame.bytes));
    assert_eq!(store.stats().origin_reads(), 2);
    Ok(())
}

#[tokio::test]
async fn configured_shield_does_not_refetch_a_rejected_frame()
-> Result<(), Box<dyn std::error::Error>> {
    let (origin, root, _) = seeded("verification-retries").await;
    let frame = release::frame(&origin, GrainId::of(release::CONTENT)).await?;
    let config = configured("collapse", root, &[], false, false)?
        .ok_or("collapse did not enable a shield")?;
    let store = config
        .verify_release(GranaryStore::new(origin.clone()))
        .await?;
    let mut bin = origin.get(&frame.location).await?.bytes().await?.to_vec();
    let start = usize::try_from(frame.offset)?;
    let end = start + usize::try_from(frame.len)?;
    let rejected = bin.get_mut(start..end).ok_or("frame is outside the bin")?;
    rejected.fill(0);
    origin.put(&frame.location, bin.into()).await?;

    let delivery = store
        .get_bin_range_body(frame.bin.digest(), frame.offset, frame.len)
        .await?;
    assert!(matches!(delivery.try_into_pin(), Err(bytes) if bytes == vec![0; end - start]));
    let stats = store.stats();
    assert_eq!(
        (
            stats.origin_reads(),
            stats.rejected_fills(),
            stats.verified_fills()
        ),
        (1, 1, 0)
    );
    Ok(())
}

#[tokio::test]
async fn configured_delivery_pin_cap_reaches_the_shield() -> Result<(), Box<dyn std::error::Error>>
{
    let (origin, root, _) = seeded("delivery-pin-cap").await;
    let frame = release::frame(&origin, GrainId::of(release::CONTENT)).await?;
    let len = u64::from(frame.len);
    let config = configured(
        "collapse",
        root,
        &[
            (
                ENV_SHIELD_CEILING_BYTES,
                // Room for the held frame, a second fill and its scratch.
                Some((2 * len + 1024).to_string().into()),
            ),
            (
                ENV_SHIELD_DELIVERY_PIN_CAP_BYTES,
                Some(len.to_string().into()),
            ),
        ],
        false,
        false,
    )?
    .ok_or("collapse did not enable a shield")?;
    let store = config.verify_release(GranaryStore::new(origin)).await?;
    let read = || store.get_bin_range_body(frame.bin.digest(), frame.offset, frame.len);

    let held = read()
        .await?
        .try_into_pin()
        .map_err(|_| "the first response was copied under a free cap")?;
    assert_eq!(held.as_ref(), frame.bytes.as_slice());
    // Collapse mode refills, and the held pin leaves no room for a second one.
    assert!(matches!(read().await?.try_into_pin(), Err(bytes) if bytes == frame.bytes));
    drop(held);
    let again = read().await?.try_into_pin();
    assert!(matches!(again, Ok(ref pin) if pin.as_ref() == frame.bytes.as_slice()));
    let stats = store.stats();
    assert_eq!(
        (
            stats.origin_reads(),
            stats.peak_delivery_pinned_bytes(),
            stats.delivery_cap_fallback_copies(),
        ),
        (3, len, 1)
    );
    Ok(())
}

#[tokio::test]
async fn verified_retain_copies_one_exact_fill_for_two_reads()
-> Result<(), Box<dyn std::error::Error>> {
    let stats = read_twice_with_retention("retain", |len| (len, len + 1024)).await?;
    assert_eq!(
        (stats.origin_reads(), stats.hits(), stats.verified_fills()),
        (1, 1, 1)
    );
    Ok(())
}

#[tokio::test]
async fn verified_retain_fills_without_caching_a_frame_over_the_retention_limit()
-> Result<(), Box<dyn std::error::Error>> {
    let stats = read_twice_with_retention("retain-limit", |len| (len - 1, len + 1024)).await?;
    assert_eq!(
        (
            stats.origin_reads(),
            stats.verified_fills(),
            stats.bypass_budget_full(),
            stats.hits(),
            stats.resident_entries(),
            stats.resident_bytes(),
        ),
        (2, 2, 0, 0, 0, 0)
    );
    Ok(())
}

#[tokio::test]
async fn verified_retain_bypasses_a_fill_that_exceeds_the_memory_ceiling()
-> Result<(), Box<dyn std::error::Error>> {
    // The frame fits the retention limit, but a fill also reserves decoded bytes.
    let stats = read_twice_with_retention("ceiling", |len| (len, len)).await?;
    assert_eq!(
        (
            stats.origin_reads(),
            stats.fill_reservation_denied(),
            stats.verified_fills(),
            stats.hits(),
            stats.resident_entries(),
            stats.resident_bytes(),
        ),
        (2, 2, 0, 0, 0, 0)
    );
    Ok(())
}

async fn read_twice_with_retention(
    name: &str,
    limits: impl FnOnce(u64) -> (u64, u64),
) -> Result<granary_store::shield::ShieldStats, Box<dyn std::error::Error>> {
    let (origin, root, _) = seeded(name).await;
    let frame = release::frame(&origin, GrainId::of(release::CONTENT)).await?;
    assert!(frame.location.as_ref().starts_with("bins/"));
    let (retain_bytes, ceiling_bytes) = limits(u64::from(frame.len));
    let config = configured(
        "retain",
        root,
        &[
            (
                ENV_SHIELD_RETAIN_BYTES,
                Some(retain_bytes.to_string().into()),
            ),
            (
                ENV_SHIELD_CEILING_BYTES,
                Some(ceiling_bytes.to_string().into()),
            ),
        ],
        false,
        false,
    )?
    .ok_or("retain did not enable a shield")?;
    let store = config.verify_release(GranaryStore::new(origin)).await?;
    for _ in 0..2 {
        let delivery = store
            .get_bin_range_body(frame.bin.digest(), frame.offset, frame.len)
            .await?;
        assert!(matches!(delivery.try_into_pin(), Err(bytes) if bytes == frame.bytes));
    }
    Ok(store.stats())
}
