// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::super::super::support::seed_public;
use super::*;
use granary_core::overlay_journal::{JOURNAL_HEADER_LEN, JournalHeader};
use granary_core::retained_submission::Scope;
use object_store::ObjectStoreExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Detaches a dead FUSE mount even if an assertion fails.
struct MountedPath(PathBuf);

impl Drop for MountedPath {
    fn drop(&mut self) {
        let _ = Command::new("/bin/umount").arg("-l").arg(&self.0).output();
    }
}

/// Builds a shipping CLI command for the private test home.
fn shipping_command_base(fx: &Composition, verb: &str) -> Command {
    let gran = std::env::var_os("GRANARY_SHIPPING_GRAN").unwrap();
    let mut command = Command::new(gran);
    command
        .env_clear()
        .env("HOME", fx.client.scratch.0.join("private"))
        .env("PATH", "/usr/bin:/bin")
        .arg(verb);
    command
}

/// Supplies the shared endpoint and scope, with the tap certificate for this process.
fn shipping_connection(fx: &Composition, command: &mut Command, certificate: &str) {
    let private = fx.client.scratch.0.join("private");
    command
        .args(["--endpoint", &fx.client.endpoint, "--pin", &fx.client.pin])
        .args(["--credential-context", "writer"])
        .arg("--key-seed")
        .arg(private.join("seed"))
        .arg("--client-cert")
        .arg(private.join(format!("{certificate}.pem")))
        .arg("--client-key")
        .arg(private.join(format!("{certificate}.key")));
}

/// Starts a foreground mount with its own cache and the supplied writer store.
fn shipping_mount(fx: &Composition, path: &Path, store: Option<&Path>) -> Process {
    let mut command = shipping_command_base(fx, "mount");
    command
        .arg("alpha")
        .arg(path)
        .arg("--foreground")
        .args(["--root-key", &format!("ed25519:{}", hex(&seed_public()))])
        .arg("--cache-dir")
        .arg(path.with_extension("cache"));
    if let Some(store) = store {
        command.arg("--writable").arg("--store-dir").arg(store);
        shipping_connection(fx, &mut command, MOUNTED_WRITER_CERT);
    } else {
        command.args(["--endpoint", &fx.client.endpoint, "--pin", &fx.client.pin]);
    }
    Process::spawn(&mut command)
}

/// Starts explicit recovery for the actual stopped writer.
fn shipping_recover(fx: &Composition, store: &Path, writer: &str) -> Process {
    let mut command = shipping_command_base(fx, "recover");
    command
        .arg(store)
        .arg("alpha")
        .args(["--writer", writer, "--acknowledge-takeover", writer]);
    shipping_connection(fx, &mut command, "client");
    Process::spawn(&mut command)
}

/// Waits for Linux to list the actual mounted filesystem.
async fn wait_for_mount(process: &mut Process, path: &Path) {
    let ready = super::super::super::support::wait_report(process, WAIT, async {
        loop {
            let table = std::fs::read("/proc/self/mountinfo").map_err(|e| e.to_string())?;
            let rows = granary_fuse::mountinfo_rows_at(&table, path).map_err(|e| e.to_string())?;
            if !rows.is_empty() {
                return Ok(());
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    process.assert_or_kill(ready.is_ok(), &format!("mount readiness: {ready:?}"));
}

/// Waits for the tap to hold a prepared request before sending it to the authority.
async fn wait_for_held_publication(process: &mut Process, marker: &Path) {
    let prepared = super::super::super::support::wait_report(process, WAIT, async {
        while !marker.exists() {
            sleep(Duration::from_millis(10)).await;
        }
        Ok::<(), String>(())
    })
    .await;
    process.assert_or_kill(
        prepared.is_ok(),
        &format!("prepared publication: {prepared:?}"),
    );
}

/// Checks that recovery stores one fresh bin and reuses it after metadata refusal.
#[tokio::test]
#[ignore = "requires Linux FUSE, real authority storage, MinIO and shipping binaries"]
async fn shipping_authority_reuses_confirmed_mount_uploads() {
    run_mount_uploads(None, None, false).await;
}

/// Real reference admission repairs deleted novelty with either absent or damaged hints.
#[tokio::test]
#[ignore = "requires Linux FUSE, real authority storage, MinIO and shipping binaries"]
async fn reference_repair_without_hint() {
    for damaged in [false, true] {
        run_mount_uploads(Some(damaged), None, false).await;
    }
}

/// Runs the shipping mount/recovery fixture, optionally losing a confirmed bin before admission.
#[expect(
    clippy::too_many_lines,
    reason = "one shipping lifecycle keeps object-loss premises, race gates and cold-reader assertions together"
)]
async fn run_mount_uploads(lose_bin: Option<bool>, late_winner: Option<&str>, inherited: bool) {
    assert!(Path::new("/dev/fuse").exists());
    let (fx, server, stop, tap) = shipping_gateway().await;
    if inherited {
        // A changed manifest still walks this inherited directory node.
        let directory = fx.client.source.join("inherited");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("file"), b"inherited content").unwrap();
    }
    let initial = Process::spawn(&mut fx.client.shipping_command(false, true));
    let capture = fx.proxy.captured().await;
    assert_eq!(fx.proxy.release(&capture).await, Ok(200));
    assert_exit(&initial.output().await, 0);

    let scratch = &fx.client.scratch.0;
    let store = scratch.join("writable-store");
    let before = fx.notes();
    assert!(before.lines().any(|line| line.starts_with("POST alpha ")));
    let bin_gate = scratch.join("hold-bin");
    std::fs::write(&bin_gate, b"hold running writer bin PUTs").unwrap();
    let mount = MountedPath(scratch.join("writable mount"));
    std::fs::create_dir(&mount.0).unwrap();
    let mut writer = shipping_mount(&fx, &mount.0, Some(&store));
    wait_for_mount(&mut writer, &mount.0).await;
    let payload = b"recovered from the stopped writer's FUSE journal";
    let file = mount.0.join("resume");
    tokio::task::spawn_blocking(move || std::fs::write(file, payload))
        .await
        .unwrap()
        .unwrap();
    writer.kill().await;
    let after_stop = fx.notes();
    let running_trace = after_stop.strip_prefix(&before).unwrap();
    assert!(!running_trace.contains("PUT /bin/"), "{running_trace}");
    drop(mount);

    let server_leaf =
        rustls_pki_types::CertificateDer::from_pem_file(scratch.join("private/server.pem"))
            .unwrap();
    let scope = Scope {
        authority_base: fx.client.endpoint.as_bytes().to_vec(),
        pins: vec![granary_net::pin::spki_digest(&server_leaf).unwrap()],
        credential_context: b"writer".to_vec(),
    };
    let digest = scope.digest().unwrap();
    let submission = store.join("publications").join(&digest).join("alpha.sub");
    let read_submission =
        || granary_core::retained_submission::decode(&std::fs::read(&submission).unwrap()).unwrap();
    let journal = std::fs::read(store.join("overlay").join(&digest).join("alpha/journal")).unwrap();
    let writer = hex(&JournalHeader::decode(&journal[..JOURNAL_HEADER_LEN])
        .unwrap()
        .writer);
    let before = fx.responses();
    let gate = scratch.join("refuse-meta");
    std::fs::write(&gate, b"block metadata after the bin PUT").unwrap();
    // Release held refusals. Late PUTs from the same TLS identity are still refused.
    std::fs::remove_file(bin_gate).unwrap();
    let first = shipping_recover(&fx, &store, &writer).output().await;
    assert_exit(&first, 1);
    let trace = fx.responses();
    let first_trace = trace.strip_prefix(&before).unwrap();
    let confirmed: Vec<_> = first_trace
        .lines()
        .filter(|line| line.starts_with("PUT /bin/"))
        .collect();
    assert_eq!(confirmed.len(), 1, "{first_trace}");
    assert!(confirmed[0].contains(" 201 "), "{first_trace}");
    assert!(
        first_trace
            .lines()
            .any(|line| line.starts_with("PUT /volume/alpha/meta/"))
    );
    assert_eq!(fx.roots().await.len(), 1);
    std::fs::remove_file(gate).unwrap();

    let before_retry = fx.notes();
    let responses_before_retry = fx.responses();
    let hold = scratch.join("hold-publication");
    let hold_replacement = scratch.join("hold-replacement");
    let mut original = None;
    if lose_bin.is_some() {
        std::fs::write(&hold, b"wait for object loss").unwrap();
    }
    if let Some(gate) = late_winner {
        std::fs::write(scratch.join(gate), b"replay the first request once").unwrap();
    }
    let mut second = shipping_recover(&fx, &store, &writer);
    if let Some(damaged) = lose_bin {
        wait_for_held_publication(&mut second, &scratch.join("publication-held")).await;
        let record = read_submission();
        assert_eq!(record.candidates.len(), 1);
        original = Some(record);
        // The backend's key ends in the digest. Listing it saves a copy of the directory scheme.
        let novelty = confirmed[0]
            .split_whitespace()
            .nth(1)
            .unwrap()
            .strip_prefix("/bin/")
            .unwrap();
        let objects = crate::composition::backend(fx.minio_endpoint());
        let prefix = object_store::path::Path::from("bins");
        let mut listed = objects.list(Some(&prefix));
        let mut deleted = 0;
        let mut inherited_bins = Vec::new();
        while let Some(object) = std::future::poll_fn(|cx| listed.as_mut().poll_next(cx)).await {
            let object = object.unwrap();
            if object.location.filename() == Some(novelty) {
                objects.delete(&object.location).await.unwrap();
                deleted += 1;
            } else if inherited {
                inherited_bins.push(object.location);
            }
        }
        assert_eq!(deleted, 1);
        let hint = store.join(format!(
            "overlay-uploads-{digest_scope}-alpha",
            digest_scope = scope.digest().unwrap()
        ));
        if damaged {
            std::fs::write(&hint, b"damaged disposable upload record").unwrap();
        } else {
            std::fs::remove_file(&hint).unwrap();
        }
        if inherited {
            std::fs::write(&hold_replacement, b"wait for inherited object loss").unwrap();
        }
        std::fs::remove_file(hold).unwrap();
        if inherited {
            wait_for_held_publication(&mut second, &scratch.join("replacement-held")).await;
            assert!(!inherited_bins.is_empty());
            for key in inherited_bins {
                objects.delete(&key).await.unwrap();
            }
            std::fs::remove_file(hold_replacement).unwrap();
        }
    }
    if inherited {
        let failed = second.output().await;
        assert_exit(&failed, 1);
        let stderr = String::from_utf8(failed.stderr).unwrap();
        assert!(stderr.lines().any(|line| line == concat!(
            "gran recover: Recovery could not confirm the outcome of a saved publication and the ",
            "store keeps your saved files, so try again once the server is reachable (SyncCommitUnresolved)."
        )), "{stderr}");
        let responses = fx.responses();
        let responses = responses.strip_prefix(&responses_before_retry).unwrap();
        let posts: Vec<_> = responses
            .lines()
            .filter(|line| line.starts_with("POST /volume/alpha/publish "))
            .map(|line| line.split_whitespace().skip(2).take(2).collect::<Vec<_>>())
            .collect();
        assert_eq!(
            posts,
            [["400", "missing-reference"], ["503", "unavailable"]],
            "{responses}"
        );
        let record = read_submission();
        let original = original.unwrap();
        assert!(!record.is_complete());
        assert_eq!(record.candidates.len(), original.candidates.len() + 1);
        let replacement = record.candidates.last().unwrap();
        let answer = record.last_response.as_ref().unwrap();
        assert_eq!(
            (
                answer.candidate,
                answer.attempt,
                answer.status,
                answer.token.as_slice()
            ),
            (
                replacement.number,
                replacement.evidence.last_answered_attempt,
                503,
                b"unavailable".as_slice(),
            ),
        );
        assert_eq!(record.publication_id, original.publication_id);
        assert_eq!(record.current, original.current);
        assert_eq!(fx.roots().await.len(), 1);
        assert!(send_signal(server.id(), "TERM").unwrap().success());
        assert_exit(&server.host_output().await, 0);
        stop.send(true).unwrap();
        timeout(super::super::super::support::HOST_DRAIN, tap)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        return;
    }
    let capture = fx.proxy.captured().await;
    assert_eq!(fx.proxy.release(&capture).await, Ok(200));
    assert_exit(&second.output().await, 0);
    let after_retry = fx.notes();
    let retry_trace = after_retry.strip_prefix(&before_retry).unwrap();
    assert_eq!(
        retry_trace.contains("PUT /bin/"),
        lose_bin.is_some() && late_winner != Some("replay-before-upload"),
        "{retry_trace}"
    );
    if lose_bin.is_some() {
        let responses = fx.responses();
        let responses = responses.strip_prefix(&responses_before_retry).unwrap();
        assert!(
            responses
                .lines()
                .any(|line| line.starts_with("POST /volume/alpha/publish 400 missing-reference ")),
            "{responses}"
        );
        let posts: Vec<_> = retry_trace
            .lines()
            .filter(|line| line.starts_with("POST alpha "))
            .collect();
        assert_eq!(
            posts.len(),
            if matches!(
                late_winner,
                Some("replay-before-upload" | "replay-after-upload")
            ) {
                1
            } else {
                2
            },
            "{retry_trace}"
        );
        let identities: Vec<_> = posts
            .iter()
            .map(|line| line.split_whitespace().skip(2).take(2).collect::<Vec<_>>())
            .collect();
        assert!(identities.iter().all(|identity| *identity == identities[0]));
        let record = read_submission();
        let original = original.unwrap();
        assert!(record.is_complete());
        assert_eq!(record.publication_id, original.publication_id);
        assert_eq!(
            record.candidates.len(),
            original.candidates.len() + usize::from(late_winner != Some("replay-before-upload"))
        );
        if let Some(gate) = late_winner {
            assert!(!scratch.join(gate).exists(), "{gate} was never consumed");
            let granary_core::retained_submission::Phase::Complete(done) = &record.phase else {
                panic!("missing completion")
            };
            assert_eq!(
                done.root == std::fs::read(scratch.join("publication-held")).unwrap(),
                gate != "replay-after-post"
            );
        }
    }
    assert_eq!(fx.roots().await.len(), 2);

    let reader = MountedPath(scratch.join("cold-reader"));
    std::fs::create_dir(&reader.0).unwrap();
    let mut child = shipping_mount(&fx, &reader.0, None);
    wait_for_mount(&mut child, &reader.0).await;
    let file = reader.0.join("resume");
    let read = tokio::task::spawn_blocking(move || std::fs::read(file))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, payload);
    assert!(send_signal(child.id(), "TERM").unwrap().success());
    assert_exit(&child.output().await, 0);
    assert!(send_signal(server.id(), "TERM").unwrap().success());
    assert_exit(&server.host_output().await, 0);
    stop.send(true).unwrap();
    assert_eq!(
        timeout(super::super::super::support::HOST_DRAIN, tap)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        granary_net::accept::ShutdownOutcome::Drained
    );
}

/// A real authority permits only one landing before uploads, around save, or after the new POST.
#[tokio::test]
#[ignore = "requires Linux FUSE, real authority storage, MinIO and shipping binaries"]
async fn reference_repair_late_winner() {
    for gate in [
        "replay-before-upload",
        "replay-after-upload",
        "replay-before-post",
        "replay-after-post",
    ] {
        run_mount_uploads(Some(false), Some(gate), false).await;
    }
}

/// Loss of inherited bins must retain the actual error and cannot be reported as repaired novelty.
#[tokio::test]
#[ignore = "requires Linux FUSE, real authority storage, MinIO and shipping binaries"]
async fn reference_repair_inherited_content() {
    run_mount_uploads(Some(false), None, true).await;
}
