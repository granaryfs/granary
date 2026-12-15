// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

// This file uses `granary_store::backend` and `object_store`
// directly, neither of which exists without the `backend` feature —
// `cargo check -p granary-store --no-default-features --all-targets`
// otherwise fails to compile this test TARGET (the library itself
// compiles fine under every feature selection; only the unconditional
// test targets did not).
#![cfg(feature = "backend")]

//! `GranaryStore` tests against a REAL `MinIO` server.
//! Tests that need a server are `#[ignore]`d.
//! `scripts/minio-harness.sh test` starts a pinned `MinIO` and runs those tests.
//!
//! The shared conformance suites and standalone bin test use a random nonce
//! in each key prefix to isolate their fixtures in a persistent bucket.
//! The standalone root and hint tests use the test tag and process ID in
//! their volume names, so a reused PID can collide with existing volumes.

#[path = "common/backend_fixtures.rs"]
mod backend_fixtures;

use backend_fixtures::{list_prefix, sample_bytes};
use granary_core::hash::GrainId;
use granary_core::rng::{ProcessRng, Rng as _};
use granary_core::rootstore::{HintRead, RootStore, RootStoreError};
use granary_core::testkit::{binstore_conformance, rootstore_conformance};
use granary_store::backend::GranaryStore;
use granary_store::http_client::NoRedirectConnector;
use object_store::aws::{AmazonS3, AmazonS3Builder};
use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpRequest, HttpResponse, HttpService,
};
use object_store::memory::InMemory;
use object_store::path::Path as StorePath;
use object_store::prefix::PrefixStore;
use object_store::{ClientOptions, ObjectMeta, ObjectStore, ObjectStoreExt as _};
use std::any::Any;
use std::future::Future;
#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
use std::pin::Pin;
#[cfg(unix)]
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

/// The bucket this lane addresses. Env-overridable like the endpoint,
/// user and password already are: this lane is not only the local
/// harness's — an operator also runs it against real AWS/R2 endpoints,
/// where a hardcoded bucket name would need a source edit. The default
/// is the harness's pre-created bucket.
fn bucket() -> String {
    std::env::var("GRANARY_MINIO_BUCKET").unwrap_or_else(|_| "granary-test".to_owned())
}

/// Build an `AmazonS3` client against the harness endpoint.
/// Each writer in the two-way race calls this to get its own connection pool.
fn client() -> AmazonS3 {
    // The HTTP client every production S3 store is built with, so this suite
    // runs the store over the same transport it ships with.
    client_with_connector(NoRedirectConnector)
}

fn client_with_connector(connector: impl HttpConnector) -> AmazonS3 {
    let endpoint = std::env::var("GRANARY_MINIO_ENDPOINT").unwrap_or_else(|_| {
        panic!(
            "GRANARY_MINIO_ENDPOINT is not set — this lane only runs via \
             `scripts/minio-harness.sh test`, which starts MinIO and \
             exports it"
        )
    });
    let user = std::env::var("GRANARY_MINIO_USER").unwrap_or_else(|_| "granary-test".to_owned());
    let pass =
        std::env::var("GRANARY_MINIO_PASS").unwrap_or_else(|_| "granary-test-secret".to_owned());
    AmazonS3Builder::new()
        .with_http_connector(connector)
        .with_endpoint(endpoint)
        .with_allow_http(true)
        .with_virtual_hosted_style_request(false)
        .with_region("us-east-1")
        .with_bucket_name(bucket())
        .with_access_key_id(user)
        .with_secret_access_key(pass)
        .build()
        .unwrap_or_else(|e| panic!("{e}"))
}

fn backend() -> GranaryStore<AmazonS3> {
    GranaryStore::new(client())
}

/// Prepare a writer with its own runtime and client before either thread
/// starts, so setup failures cannot strand a peer at the barrier.
/// The returned closure runs on its own OS thread and reports whether
/// its PUT interval overlapped the peer's. See the race test below.
fn prepare_put_root(
    vol: String,
    seq: u64,
    body: Vec<u8>,
    ready: Arc<Barrier>,
    in_flight: Arc<AtomicUsize>,
) -> impl FnOnce() -> (Result<(), RootStoreError>, bool) + Send {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let store = backend();
    move || {
        // Neither writer can issue its PUT until both independent clients
        // and runtimes are ready. There is no client-side winner ordering.
        ready.wait();
        let overlapped = in_flight.fetch_add(1, Ordering::SeqCst) == 1;
        let result = rt.block_on(store.put_root(&vol, seq, body));
        in_flight.fetch_sub(1, Ordering::SeqCst);
        (result, overlapped)
    }
}

/// A volume name scoped to the test tag and process ID. Reusing both
/// values reuses the name in a persistent bucket.
#[expect(
    clippy::disallowed_methods,
    reason = "the PID scopes standalone test volumes"
)]
fn unique_volume(tag: &str) -> String {
    let pid = std::process::id();
    format!("gtest-{tag}-{pid}")
}

type PrefixedBackend<S> = GranaryStore<PrefixStore<S>>;

fn fresh_test_prefix(tag: &str) -> String {
    // Add entropy because persistent buckets can see the same PID across hosts or runs.
    let nonce = ProcessRng::new().next_u64();
    format!("{}-{nonce:016x}", unique_volume(tag))
}

fn prefixed_backend<S: ObjectStore>(store: S, prefix: &str) -> PrefixedBackend<S> {
    GranaryStore::new(PrefixStore::new(store, prefix))
}

async fn run_conformance_twice<S: ObjectStore>(
    tag: &str,
    make_bucket: impl Fn() -> S,
    suite: impl AsyncFn(&PrefixedBackend<S>),
) {
    // Leave the first pass's objects in the bucket so fixed keys expose prefix reuse.
    for _ in 0..2 {
        let prefix = fresh_test_prefix(tag);
        suite(&prefixed_backend(make_bucket(), &prefix)).await;
    }
}

#[tokio::test]
#[ignore = "needs a live MinIO — run scripts/minio-harness.sh test"]
async fn minio_satisfies_the_shared_binstore_conformance_suite() {
    run_conformance_twice("binstore-conformance", client, binstore_conformance).await;
}

#[tokio::test]
#[ignore = "needs a live MinIO — run scripts/minio-harness.sh test"]
async fn minio_satisfies_the_shared_rootstore_conformance_suite() {
    run_conformance_twice("rootstore-conformance", client, rootstore_conformance).await;
}

#[expect(
    clippy::disallowed_methods,
    reason = "a joined task captures panics in backend tests outside the simulator"
)]
async fn task_panic(run: impl Future<Output = ()> + Send + 'static) -> Option<Box<dyn Any + Send>> {
    tokio::spawn(run)
        .await
        .err()
        .map(tokio::task::JoinError::into_panic)
}

// Match the opening assertions in binstore_conformance and put_root_is_create_if_absent
// using Rust's assert_eq! panic format for the message and actual value.
const BIN_COLLISION: &str = "a first put_bin must report the bin NOVEL\n  left: Ok(false)";
const ROOT_COLLISION: &str =
    "a first put_root at a free seq must succeed\n  left: Err(AlreadyExists)";

#[track_caller]
fn assert_collision_panic(panic: Option<Box<dyn Any + Send>>, collision: &str, diagnostic: &str) {
    let message = panic.and_then(|payload| payload.downcast::<String>().ok());
    assert!(
        message
            .as_ref()
            .is_some_and(|message| message.contains(collision)),
        "{diagnostic}, got {message:?}"
    );
}

async fn assert_prefix_collision<F: Future<Output = ()> + Send + 'static>(
    run: impl Fn() -> F,
    collision: &str,
) {
    run().await;
    assert_collision_panic(
        task_panic(run()).await,
        collision,
        "expected a collision on the first write of the second pass",
    );
}

async fn assert_binstore_prefix_collision<S: ObjectStore>(
    backend: impl Fn() -> PrefixedBackend<S>,
) {
    assert_prefix_collision(
        || {
            let store = backend();
            async move { binstore_conformance(&store).await }
        },
        BIN_COLLISION,
    )
    .await;
}

async fn sorted_prefix_listing(bucket: &impl ObjectStore, prefix: &str) -> Vec<ObjectMeta> {
    let mut objects = list_prefix(bucket, &StorePath::from(prefix)).await;
    objects.sort_unstable_by(|left, right| left.location.cmp(&right.location));
    objects
}

async fn assert_empty_prefix(bucket: &impl ObjectStore, prefix: &str) {
    let objects = sorted_prefix_listing(bucket, prefix).await;
    assert!(
        objects.is_empty(),
        "expected an empty namespace under {prefix}, got {objects:?}"
    );
}

async fn check_reused_conformance_prefixes<S: ObjectStore + Clone>(bucket: S) {
    let prefix = fresh_test_prefix("reused-conformance");
    let bin_prefix = format!("{prefix}/bins");
    let root_prefix = format!("{prefix}/roots");
    assert_empty_prefix(&bucket, &bin_prefix).await;
    assert_empty_prefix(&bucket, &root_prefix).await;
    assert_binstore_prefix_collision(|| prefixed_backend(bucket.clone(), &bin_prefix)).await;
    let bin_objects = sorted_prefix_listing(&bucket, &bin_prefix).await;
    assert!(
        !bin_objects.is_empty(),
        "BinStore suite wrote no objects under {bin_prefix}"
    );

    assert_empty_prefix(&bucket, &root_prefix).await;
    assert_prefix_collision(
        || {
            let store = prefixed_backend(bucket.clone(), &root_prefix);
            async move { rootstore_conformance(&store).await }
        },
        ROOT_COLLISION,
    )
    .await;
    assert!(
        !sorted_prefix_listing(&bucket, &root_prefix)
            .await
            .is_empty(),
        "RootStore suite wrote no objects under {root_prefix}"
    );
    assert_eq!(
        sorted_prefix_listing(&bucket, &bin_prefix).await,
        bin_objects,
        "RootStore suite changed objects under {bin_prefix}"
    );
}

#[tokio::test]
#[ignore = "needs a live MinIO — run scripts/minio-harness.sh test"]
async fn minio_shared_conformance_suites_reject_a_reused_prefix() {
    check_reused_conformance_prefixes(client()).await;
}

#[tokio::test]
async fn a_collision_on_the_first_pass_fails_the_reuse_check() {
    let occupied = "occupied";
    let bucket = Arc::new(InMemory::new());
    let store = prefixed_backend(Arc::clone(&bucket), occupied);
    binstore_conformance(&store).await;

    let attempts = Arc::new(AtomicUsize::new(0));
    let suite_attempts = Arc::clone(&attempts);
    let panic = task_panic(async move {
        assert_binstore_prefix_collision(|| {
            suite_attempts.fetch_add(1, Ordering::Relaxed);
            prefixed_backend(Arc::clone(&bucket), occupied)
        })
        .await;
    })
    .await;

    assert_collision_panic(
        panic,
        BIN_COLLISION,
        "the first pass collision must propagate",
    );
    assert_eq!(
        attempts.load(Ordering::Relaxed),
        1,
        "the first pass collision must stop the reuse check"
    );
}

#[tokio::test]
async fn each_reuse_check_starts_in_its_own_empty_prefix() {
    let bucket = Arc::new(InMemory::new());
    for _ in 0..2 {
        check_reused_conformance_prefixes(Arc::clone(&bucket)).await;
    }
}

#[cfg(unix)]
const REEXEC_PREFIX_PROBE: &str = "reexec-prefix-probe";
#[cfg(unix)]
const BIN_KEY_RECORD: &str = "conformance bin key: ";

#[cfg(unix)]
#[tokio::test]
async fn print_conformance_bin_keys_for_same_pid() {
    let bucket = Arc::new(InMemory::new());
    run_conformance_twice(
        "binstore-conformance",
        || Arc::clone(&bucket),
        binstore_conformance,
    )
    .await;
    for object in sorted_prefix_listing(&bucket, "").await {
        // Bin keys end in bins/<fanout>/<digest>. The suite also writes metadata.
        if object
            .location
            .parts()
            .rev()
            .nth(2)
            .is_some_and(|part| part.as_ref() == "bins")
        {
            // Start a fresh stdout line even when libtest has printed its test name.
            println!("\n{BIN_KEY_RECORD}{}", object.location);
        }
    }
    if std::env::args_os().any(|arg| arg == REEXEC_PREFIX_PROBE) {
        std::io::stdout().flush().unwrap_or_else(|e| panic!("{e}"));
        // exec preserves the PID and replaces the address space, including the RNG state.
        let error = prefix_probe_command().exec();
        panic!("could not re-exec the prefix probe: {error}");
    }
}

#[cfg(unix)]
fn prefix_probe_command() -> Command {
    let executable = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
    let mut command = Command::new(executable);
    command.args([
        "--exact",
        "print_conformance_bin_keys_for_same_pid",
        "--nocapture",
        "--test-threads=1",
    ]);
    command
}

#[cfg(unix)]
#[tokio::test]
#[expect(
    clippy::disallowed_methods,
    reason = "subprocess waits run on the blocking pool outside the simulator"
)]
async fn same_pid_gets_fresh_prefixes_across_exec() {
    let output = tokio::task::spawn_blocking(|| {
        // The skip filter matches no test. It marks the first executable image for re-exec.
        prefix_probe_command()
            .args(["--skip", REEXEC_PREFIX_PROBE])
            .output()
    })
    .await
    .unwrap_or_else(|e| panic!("could not join the prefix probe: {e}"))
    .unwrap_or_else(|e| panic!("could not run the prefix probe: {e}"));
    assert!(
        output.status.success(),
        "prefix probe exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap_or_else(|e| panic!("{e}"));
    let mut keys: Vec<_> = stdout
        .lines()
        .filter_map(|line| line.strip_prefix(BIN_KEY_RECORD))
        .filter(|key| !key.is_empty())
        .collect();
    assert_eq!(
        keys.len(),
        4,
        "expected two bin keys from each process image in {stdout:?}"
    );
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(
        keys.len(),
        4,
        "expected four distinct bin keys, got {keys:?}"
    );
}

#[tokio::test]
#[ignore = "needs a live MinIO — run scripts/minio-harness.sh test"]
async fn put_root_winner_then_loser_body_unchanged() {
    let store = backend();
    let vol = unique_volume("winner-loser");

    assert_eq!(store.put_root(&vol, 1, vec![0xAA]).await, Ok(()));
    // The loser sees AlreadyExists (a genuine 412 from the server) and
    // the stored body is UNCHANGED — never last-writer-wins.
    assert_eq!(
        store.put_root(&vol, 1, vec![0xBB]).await,
        Err(RootStoreError::AlreadyExists)
    );
    assert_eq!(store.get_root(&vol, 1).await, Ok(Some(vec![0xAA])));
}

/// The cheap-poll property on a REAL server: `MinIO`'s `ETag` is
/// content-derived (an MD5 of the body, quoted per RFC 9110), not a
/// per-store counter the way `InMemory`'s is — so a 304 here is
/// evidence the revalidation actually round-tripped an `If-None-Match`
/// the server itself matched, not an artifact of a fake always agreeing
/// with itself.
#[tokio::test]
#[ignore = "needs a live MinIO — run scripts/minio-harness.sh test"]
async fn hint_lifecycle_including_a_genuine_304() {
    let store = backend();
    let vol = unique_volume("hint-lifecycle");

    assert_eq!(store.read_hint(&vol, None).await, Ok(HintRead::Missing));

    assert_eq!(store.write_hint(&vol, 1).await, Ok(()));
    let t1 = match store.read_hint(&vol, None).await {
        Ok(HintRead::Current { seq: 1, token }) => token,
        other => panic!("want Current{{seq:1,..}}, got {other:?}"),
    };

    // Revalidate with the same token: a genuine 304, empty body.
    assert_eq!(
        store.read_hint(&vol, Some(&t1)).await,
        Ok(HintRead::NotModified)
    );

    // A new publish changes the body (and the ETag with it); the cached
    // token is now stale and the reader gets the body back, not a 304.
    assert_eq!(store.write_hint(&vol, 2).await, Ok(()));
    let t2 = match store.read_hint(&vol, Some(&t1)).await {
        Ok(HintRead::Current { seq: 2, token }) => {
            assert_ne!(token, t1);
            token
        }
        other => panic!("want Current{{seq:2,..}} with a new token, got {other:?}"),
    };

    // Republish seq 1's exact body (`format_hint_body` is a pure function
    // of seq, so this is byte-identical to the very first write). MinIO's
    // ETag is an MD5 of the body (RFC 9110), not a per-store counter the
    // way InMemory's is — so this must reproduce seq 1's ORIGINAL token,
    // proving the 304 above was a genuine conditional GET the server
    // itself matched, not an artifact of a fake always agreeing with
    // itself.
    assert_eq!(store.write_hint(&vol, 1).await, Ok(()));
    let t3 = match store.read_hint(&vol, Some(&t2)).await {
        Ok(HintRead::Current { seq: 1, token }) => token,
        other => panic!("want Current{{seq:1,..}} with a new token, got {other:?}"),
    };
    assert_eq!(
        t3, t1,
        "MinIO's ETag is content-derived: republishing seq 1's exact body \
         must reproduce its original ETag"
    );
}

/// The two-way `put_root` race, run for real: two `GranaryStore`s over
/// two independently-built `AmazonS3` clients race `put_root` at the
/// same fresh seq with different bodies, 20 times. Each round must
/// produce exactly one `Ok` and one `AlreadyExists`, and the object the
/// server actually stored must be the winner's body — not a client-side
/// assumption.
///
/// Each side runs on its OWN OS thread with its OWN single-threaded
/// `tokio` runtime, not `tokio::join!` on one runtime. A current-thread
/// `join!` does not guarantee contention: the first future can complete
/// before the second is polled. The two OS threads can progress
/// independently while racing at the same TCP listener. A per-round
/// barrier releases them only after both clients and runtimes are ready.
/// An atomic counter brackets each `block_on(put_root)` call; at least one
/// round must observe both intervals in flight. This detects serialization
/// of the writer calls by the test harness without relying on win counts.
/// It does not prove overlapping network requests or detect a lock inside
/// `put_root`. `AlreadyExists` alone also holds for sequential writes; it
/// checks conditional-write behavior, not overlap. Either writer may win
/// every round under server/OS scheduling bias.
#[test]
#[ignore = "needs a live MinIO — run scripts/minio-harness.sh test"]
fn put_root_race_twenty_rounds_exactly_one_winner_each() {
    let vol = unique_volume("race");
    let reader = backend();
    let reader_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));

    let mut any_round_overlapped = false;
    for round in 0u64..20 {
        let seq = round + 1;
        let marker = u8::try_from(round).unwrap_or_else(|e| panic!("{e}"));
        let body_a = vec![0xAA, marker];
        let body_b = vec![0xBB, marker];

        let ready = Arc::new(Barrier::new(2));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let writer_a = prepare_put_root(
            vol.clone(),
            seq,
            body_a.clone(),
            Arc::clone(&ready),
            Arc::clone(&in_flight),
        );
        let writer_b = prepare_put_root(vol.clone(), seq, body_b.clone(), ready, in_flight);
        let thread_a = std::thread::spawn(writer_a);
        let thread_b = std::thread::spawn(writer_b);

        let (res_a, overlapped_a) = thread_a
            .join()
            .unwrap_or_else(|e| panic!("thread A panicked: {e:?}"));
        let (res_b, overlapped_b) = thread_b
            .join()
            .unwrap_or_else(|e| panic!("thread B panicked: {e:?}"));
        any_round_overlapped |= overlapped_a || overlapped_b;

        let winner_body = match (&res_a, &res_b) {
            (Ok(()), Err(RootStoreError::AlreadyExists)) => &body_a,
            (Err(RootStoreError::AlreadyExists), Ok(())) => &body_b,
            other => {
                panic!("round {round}: want exactly one Ok + one AlreadyExists, got {other:?}")
            }
        };

        assert_eq!(
            reader_rt.block_on(reader.get_root(&vol, seq)),
            Ok(Some(winner_body.clone()))
        );
    }
    assert!(
        any_round_overlapped,
        "no overlapping writer PUT intervals observed in 20 rounds"
    );
}

#[tokio::test]
#[ignore = "needs a live MinIO — run scripts/minio-harness.sh test"]
async fn max_seq_numeric_max_with_scrambled_insertions_and_current_present() {
    let store = backend();
    let vol = unique_volume("max-seq");

    for seq in [3u64, 1, 2, 10] {
        assert_eq!(store.put_root(&vol, seq, vec![0]).await, Ok(()));
    }
    // CURRENT under the same prefix must not be mistaken for a root.
    assert_eq!(store.write_hint(&vol, 3).await, Ok(()));

    assert_eq!(store.max_seq(&vol).await, Ok(Some(10)));

    let empty_vol = unique_volume("max-seq-empty");
    assert_eq!(store.max_seq(&empty_vol).await, Ok(None));
}

#[tokio::test]
#[ignore = "needs a live MinIO — run scripts/minio-harness.sh test"]
async fn bin_dedup_and_range_read_exact_bytes_on_a_one_mib_object() {
    check_one_mib_bin(client()).await;
}

async fn check_one_mib_bin(bucket: impl ObjectStore) {
    let store = prefixed_backend(bucket, &fresh_test_prefix("one-mib-bin"));
    let offset = 500_000u64;
    let offset_usize = usize::try_from(offset).unwrap_or_else(|e| panic!("{e}"));
    let mut data = sample_bytes(1024 * 1024);
    // Only the requested slice starts with this byte.
    *data
        .get_mut(offset_usize)
        .unwrap_or_else(|| panic!("test buffer too short")) = 0xFF;
    let digest = *GrainId::of(&data).digest();

    assert_eq!(store.put_bin(&digest, data.clone()).await, Ok(true));
    // Same digest again: dedup success, not an error.
    assert_eq!(store.put_bin(&digest, data.clone()).await, Ok(false));

    // A range read in the middle of the object.
    let len = 4096u32;
    let len_usize = usize::try_from(len).unwrap_or_else(|e| panic!("{e}"));
    let expected = data
        .get(offset_usize..offset_usize + len_usize)
        .unwrap_or_else(|| panic!("test buffer too short"))
        .to_vec();

    assert_eq!(
        store.get_bin_range(&digest, offset, len).await,
        Ok(expected)
    );
}

#[tokio::test]
async fn the_one_mib_fixture_can_run_twice_in_the_same_bucket() {
    let bucket = Arc::new(InMemory::new());
    check_one_mib_bin(Arc::clone(&bucket)).await;
    check_one_mib_bin(bucket).await;
}

/// THE ADVERSARIAL HINT CASES, ON A REAL SERVER.
///
/// The advisory contract is that a bad `CURRENT` body degrades to
/// `Missing` — never `Err`, which would wedge every reader's poll. The
/// hermetic lane proved that on `InMemory`, and `InMemory` was the
/// wrong witness: it evaluates ranges CLIENT-side and clamps, while a
/// real HTTP backend evaluates them server-side and `object_store`
/// hard-requires a 206 for any ranged GET. A suffix range on a
/// ZERO-LENGTH representation is unsatisfiable (RFC 9110 §14.1.1), so
/// S3/MinIO answered 416/200 and `read_hint` returned `Err(Backend)` —
/// one 0-byte PUT by any bucket writer wedged every reader, the exact
/// wedge the contract exists to prevent, reintroduced by a fix one
/// layer down and invisible because this lane had no garbage-body case
/// at all.
///
/// So the adversarial cases live HERE, against a real server, not only
/// in the hermetic lane. Each body is planted through the RAW client
/// (the `RootStore` API cannot write a malformed hint — `write_hint`
/// is total over `u64`), then read back through `read_hint`.
#[tokio::test]
#[ignore = "needs a live MinIO — run scripts/minio-harness.sh test"]
async fn garbage_hint_bodies_degrade_to_missing_on_a_real_backend() {
    let raw = client();
    let store = backend();

    // (label, body) — every one of these is a legitimate thing an
    // attacker (or a buggy peer) can PUT at an attacker-writable key.
    let cases: Vec<(&str, Vec<u8>)> = vec![
        // THE ZERO-BYTE CASE. No byte range is satisfiable on a
        // zero-length representation, so this is the one that broke.
        ("zero-byte", Vec::new()),
        // Shorter than the fixed width, but nonempty.
        ("short", b"123".to_vec()),
        // Right width, not digits.
        ("non-digit", b"00000000000000000abc".to_vec()),
        // Right width, digits, plus a trailing newline (the shape a
        // shell `echo > CURRENT` produces).
        ("trailing-newline", b"00000000000000000001\n".to_vec()),
        // Oversized: must not wedge, and must not be downloaded whole.
        ("oversized", vec![b'9'; 1024 * 1024]),
        // Not UTF-8 at the right width.
        ("non-utf8", vec![0xFF; 20]),
    ];

    for (label, body) in cases {
        let vol = unique_volume(&format!("hint-garbage-{label}"));
        let key = StorePath::from(format!("root/{vol}/CURRENT"));
        raw.put(&key, body.into())
            .await
            .unwrap_or_else(|e| panic!("{label}: plant failed: {e}"));
        assert_eq!(
            store.read_hint(&vol, None).await,
            Ok(HintRead::Missing),
            "{label}: a garbage CURRENT body must degrade to Missing on a \
             real backend, never Err — an Err here wedges every reader's \
             hint poll"
        );
    }
}

/// The forward-probe recovery a garbage hint threatens, end to end on a
/// real server: with a WEDGED-shaped hint (the 0-byte body) sitting at
/// `CURRENT`, a reader must still find the true head through the
/// documented fallback rather than failing. Proves the degradation is
/// USEFUL, not merely non-erroring — `Missing` is only the right answer
/// if the reader can still get home from it.
#[tokio::test]
#[ignore = "needs a live MinIO — run scripts/minio-harness.sh test"]
async fn a_zero_byte_hint_still_leaves_the_head_discoverable() {
    let raw = client();
    let store = backend();
    let vol = unique_volume("hint-zero-recovery");

    assert_eq!(store.put_root(&vol, 1, vec![0xAA]).await, Ok(()));
    assert_eq!(store.put_root(&vol, 2, vec![0xBB]).await, Ok(()));

    let key = StorePath::from(format!("root/{vol}/CURRENT"));
    raw.put(&key, Vec::new().into())
        .await
        .unwrap_or_else(|e| panic!("plant failed: {e}"));

    assert_eq!(store.read_hint(&vol, None).await, Ok(HintRead::Missing));
    // The Missing fallback: list the chain, client-side numeric max.
    assert_eq!(store.max_seq(&vol).await, Ok(Some(2)));
    assert_eq!(store.get_root(&vol, 2).await, Ok(Some(vec![0xBB])));
}

/// Counts outgoing `ListObjectsV2` requests and keys in `MinIO`'s raw
/// responses before the client parses the page or filters any key.
#[derive(Debug, Clone)]
struct ListTrace {
    observed: Arc<Mutex<ListObservations>>,
    last_root: String,
}

#[derive(Debug, Default)]
struct ListObservations {
    requests: usize,
    keys_per_page: Vec<usize>,
    last_root_page: Option<usize>,
}

impl ListTrace {
    fn take(&self) -> ListObservations {
        std::mem::take(&mut *self.observed.lock().unwrap_or_else(|e| panic!("{e}")))
    }
}

impl HttpConnector for ListTrace {
    fn connect(&self, options: &ClientOptions) -> object_store::Result<HttpClient> {
        Ok(HttpClient::new(TracedClient {
            inner: NoRedirectConnector.connect(options)?,
            trace: self.clone(),
        }))
    }
}

#[derive(Debug)]
struct TracedClient {
    inner: HttpClient,
    trace: ListTrace,
}

impl HttpService for TracedClient {
    // Match the boxed future in HttpService's async method signature.
    fn call<'a, 'f>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send + 'f>>
    where
        'a: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            let is_list = request
                .uri()
                .query()
                .is_some_and(|query| query.split('&').any(|param| param == "list-type=2"));
            if !is_list {
                return self.inner.execute(request).await;
            }
            self.trace
                .observed
                .lock()
                .unwrap_or_else(|e| panic!("{e}"))
                .requests += 1;
            let response = self.inner.execute(request).await?;
            let (parts, body) = response.into_parts();
            let bytes = body.bytes().await?;
            let xml = std::str::from_utf8(&bytes).unwrap_or_else(|e| panic!("{e}"));
            let mut observed = self.trace.observed.lock().unwrap_or_else(|e| panic!("{e}"));
            observed
                .keys_per_page
                .push(xml.matches("<Contents>").count());
            if xml.contains(&self.trace.last_root) {
                observed.last_root_page = Some(observed.keys_per_page.len());
            }
            Ok(HttpResponse::from_parts(parts, bytes.into()))
        })
    }
}

/// Linux `MinIO` venue. The narrow probes at both depths each return one
/// key in one response. The wider probe must consume later pages even
/// when the prefix also has non-root objects and reserved sequences.
#[tokio::test]
#[ignore = "needs a live MinIO — run scripts/minio-harness.sh test"]
async fn max_seq_above_paginates_and_pushes_down_the_offset_on_minio() {
    let vol = unique_volume("list-offset");
    let trace = ListTrace {
        observed: Arc::default(),
        last_root: format!("<Key>root/{vol}/{:020}</Key>", 10_000),
    };
    let raw = client();
    let store = GranaryStore::new(client_with_connector(trace.clone()));
    let mut depth = 0;
    for top in [2_500_u64, 10_000] {
        for seq in (depth + 1)..=top {
            raw.put(
                &StorePath::from(format!("root/{vol}/{seq:020}")),
                Vec::new().into(),
            )
            .await
            .unwrap();
        }
        depth = top;
        assert_eq!(store.max_seq_above(&vol, top - 1).await, Ok(Some(top)));
        let observed = trace.take();
        eprintln!("{vol}, depth {top}, floor {}: {observed:?}", top - 1);
        assert_eq!(observed.requests, 1, "list requests at depth {top}");
        assert_eq!(observed.keys_per_page, [1], "keys returned at depth {top}");
    }

    for name in [
        format!("{:020}", 0),
        format!("{:020}", u64::MAX),
        "CURRENT".to_owned(),
        format!("junk/{:020}", depth + 1),
    ] {
        raw.put(
            &StorePath::from(format!("root/{vol}/{name}")),
            Vec::new().into(),
        )
        .await
        .unwrap();
    }
    let floor = depth - 2_500;
    let above = store.max_seq_above(&vol, floor).await;
    let observed = trace.take();
    assert!(
        observed.last_root_page.is_some_and(|page| page > 1),
        "expected the maximum on a later page: {observed:?}"
    );
    assert_eq!(observed.keys_per_page.iter().sum::<usize>(), 2_503);
    assert_eq!(above, Ok(Some(depth)));
    assert_eq!(
        above,
        store
            .max_seq(&vol)
            .await
            .map(|head| head.filter(|seq| *seq > floor))
    );
}
