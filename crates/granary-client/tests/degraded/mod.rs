// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Degraded reads through the in-memory publication seam.

use super::*;

// -------------------------------------------------- degraded-mode fixtures

/// A one-file, TWO-grain tree — `seed_tree`'s single-grain shape cannot
/// model "position 0 cached, position 1 evicted" at all, and that
/// distinction is the whole point of
/// `a_partially_cached_file_fails_not_truncates`.
async fn published_volume_two_grain_file() -> (FakeRemote, ResolveOutcome, GrainId, GrainId) {
    let remote = FakeRemote::default();
    let source = FakeSource::default();
    let body_a = b"grain A: stays cached".to_vec();
    let body_b = b"grain B: gets evicted before the degraded read".to_vec();
    let len_a = u32::try_from(body_a.len()).unwrap_or_else(|e| panic!("{e}"));
    let len_b = u32::try_from(body_b.len()).unwrap_or_else(|e| panic!("{e}"));
    let grain_a = source.put(body_a);
    let grain_b = source.put(body_b);
    let entries = vec![manifest::DirEntry {
        name: manifest::Name::new(b"f".to_vec()).unwrap_or_else(|e| panic!("{e}")),
        kind: EntryKind::File {
            exec: false,
            size: u64::from(len_a) + u64::from(len_b),
            grains: manifest::FileGrains::Inline(vec![
                manifest::GrainRef {
                    id: grain_a,
                    unpacked_len: len_a,
                },
                manifest::GrainRef {
                    id: grain_b,
                    unpacked_len: len_b,
                },
            ]),
        },
    }];
    let leaf = manifest::encode_dir_leaf(&entries).unwrap_or_else(|e| panic!("{e}"));
    let manifest_root = source.put(leaf);
    let prepared = prepare_from_manifest(
        &remote,
        &source,
        manifest_root,
        granary_client::HarvestStats::default(),
        &volume(),
        &key(),
        &identity(),
        now(),
        Policy::default(),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    commit(&remote, prepared)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let view = resolve_head(
        &remote,
        volume().as_str(),
        &head_ctx(),
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("a committed volume must resolve: {e}"));
    (remote, view, grain_a, grain_b)
}

/// Where `Cache` stores a content-addressed object on disk (mirrors
/// the cache module's own `object_path` (`cache/paths.rs`), which is
/// `pub(crate)` and so not exposed to this crate — the frozen on-disk shape is what a test reaching around the
/// public API to model a competing-writer eviction is allowed to know).
fn cached_object_path(scratch: &ScratchDir, id: &GrainId) -> PathBuf {
    let hex = id.digest_hex();
    let fanout = hex.get(..2).unwrap_or("00");
    scratch.0.join("objects").join(fanout).join(&hex)
}

/// Every object file on disk, with its bytes.
fn cached_objects(scratch: &ScratchDir) -> Vec<(PathBuf, Vec<u8>)> {
    let entries = |dir: &Path| {
        std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("{e}"))
            .map(|entry| entry.unwrap_or_else(|e| panic!("{e}")).path())
            .collect::<Vec<_>>()
    };
    entries(&scratch.0.join("objects"))
        .iter()
        .flat_map(|fanout| entries(fanout))
        .map(|path| {
            let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{e}"));
            (path, bytes)
        })
        .collect()
}

/// Where `Cache` stores a root's raw bytes on disk (Roots section, same
/// doc) — the 20-digit zero-padded leaf `cache.rs`'s own suite pins.
fn cached_root_path(scratch: &ScratchDir, seq: u64) -> PathBuf {
    scratch
        .0
        .join("roots")
        .join(volume().as_str())
        .join(format!("{seq:020}"))
}

/// One captured `tracing::warn!` event's fields — just the ones the
/// degraded-announce tests below need.
#[derive(Debug, Default, Clone)]
struct DegradedWarnFields {
    message: Option<String>,
    volume: Option<String>,
    seq: Option<u64>,
    age: Option<String>,
}

impl tracing::field::Visit for DegradedWarnFields {
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if field.name() == "seq" {
            self.seq = Some(value);
        } else if field.name() == "age" {
            self.age = Some(value.to_string());
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.text(field.name(), value);
    }

    /// The fallback every other `record_*` funnels through — a
    /// `%`-sigil field's value arrives here, not through `record_str`
    /// (mirrors `cache.rs`'s own capture idiom).
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let rendered = format!("{value:?}");
        self.text(field.name(), rendered.trim_matches('"'));
    }
}

impl DegradedWarnFields {
    fn text(&mut self, name: &str, value: &str) {
        match name {
            "message" => self.message = Some(value.to_owned()),
            "volume" => self.volume = Some(value.to_owned()),
            "age" => self.age = Some(value.to_owned()),
            _other => {}
        }
    }
}

/// Every WARN-level event recorded, in order — proves the ANNOUNCE half
/// of rule (c) (naming the volume/seq/age), not merely that the resolve
/// did not panic.
#[derive(Clone, Default)]
struct WarnCapture(std::sync::Arc<Mutex<Vec<DegradedWarnFields>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WarnCapture {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if *event.metadata().level() != tracing::Level::WARN {
            return;
        }
        let mut fields = DegradedWarnFields::default();
        event.record(&mut fields);
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(fields);
    }
}

/// `n` seqs of the SAME tree, published as a dedup-only republish chain
/// and every one PROPERLY SIGNED with `key()` —
/// `a_republish_against_fakes_advances_the_seq_and_links_the_chain`'s
/// own loop, generalised and returning each `Prepared::root_bytes`
/// captured before `commit` consumes it.
///
/// **Why this and not `Draft::after(..).store(..)`.** `Draft` leaves
/// the previous root's signature on the new document — deliberately
/// WRONG once the seq/epoch/parent change (that struct's own doc: "the
/// oracle does not check it and does not need to… these are structural
/// fixtures, not authenticity ones"). The gate below requires a
/// VERIFYING reader for every degraded serve, so a degraded-read
/// fixture with `seq >= 2` needs multi-seq SIGNATURES, not merely
/// multi-seq structure — `Draft` answers a question these tests do
/// not ask.
async fn published_volume_chain(seqs: u64) -> (FakeRemote, Vec<Vec<u8>>) {
    let remote = FakeRemote::default();
    let source = FakeSource::default();
    let manifest_root = seed_tree(&source);
    let mut root_bytes = Vec::new();
    for expected_seq in 1..=seqs {
        let prepared = prepare_from_manifest(
            &remote,
            &source,
            manifest_root,
            granary_client::HarvestStats::default(),
            &volume(),
            &key(),
            &identity(),
            now(),
            Policy::default(),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(prepared.seq(), expected_seq);
        root_bytes.push(prepared.root_bytes.clone());
        commit(&remote, prepared)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    }
    (remote, root_bytes)
}

// ----------------------------------------------------- degraded-mode tests

/// Test 2: the fresh-process shape — `cache.close()`, a NEW
/// `Cache::open` on the SAME dir, and a NEW remote that refuses
/// everything (nothing carried in memory from the warm resolve). The
/// volume is published TWICE first, so the degraded read's `check_chain`
/// runs with `seq >= 2` — making ancestor-root reads
/// through the SAME cache-read helper as the head root load-bearing.
///
/// **Verifying reader (gate rule (e)):** a transport-down degraded
/// serve now requires a `RootVerifier` that actually checks something —
/// see `resolve_head_degraded`'s own doc. Both the warm and the
/// degraded call use `anchor(key().public_key())` so the SAME reader
/// identity is exercised warm and cold, matching how a real client
/// would be configured.
#[tokio::test]
async fn server_down_after_a_fresh_process_still_serves_cached_reads() {
    let (remote, roots) = published_volume_chain(2).await;
    let trusted = anchor(key().public_key());

    let scratch = ScratchDir::new();
    let mut warm_cache = fresh_cache(&scratch);
    let mut warm_collected: BTreeMap<GrainId, Vec<u8>> = BTreeMap::new();
    let warm = resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut warm_cache),
        ResolveTarget::WholeTree,
        &mut |id, bytes| {
            warm_collected.insert(id, bytes.to_vec());
            Ok(())
        },
    )
    .await
    .unwrap_or_else(|e| panic!("the warm resolve must succeed while the server is up: {e}"));
    assert_eq!(warm.seq, 2);
    warm_cache.close().unwrap_or_else(|e| panic!("{e}"));

    // Fresh process: a NEW Cache::open on the same dir, a NEW remote.
    let mut fresh = fresh_cache(&scratch);
    let dead = FakeRemote::default();
    dead.go_down();

    let mut degraded_collected: BTreeMap<GrainId, Vec<u8>> = BTreeMap::new();
    let degraded = resolve_head_verified(
        &dead,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut fresh),
        ResolveTarget::WholeTree,
        &mut |id, bytes| {
            degraded_collected.insert(id, bytes.to_vec());
            Ok(())
        },
    )
    .await
    .unwrap_or_else(|e| panic!("a degraded read from a fresh process must still succeed: {e}"));

    assert_eq!(degraded.seq, 2, "must serve the seq it was warmed at");
    assert_eq!(degraded.root_bytes, roots[1], "byte-identical root bytes");
    assert_eq!(
        degraded_collected, warm_collected,
        "byte-identical content, object for object"
    );
}

// The installed local writer belongs to the process for its entire lifetime.
// This repeats `test_child::in_test_child` on purpose: an integration test sees
// only the public library, and the feature that exports the shared one is off
// by default.
fn in_local_report_child(identity: &str) -> bool {
    if std::env::var("GRANARY_LOCAL_REPORT_TEST_CHILD")
        .ok()
        .as_deref()
        == Some(identity)
    {
        return true;
    }
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
    let output = std::process::Command::new(exe)
        .args(["--exact", identity, "--nocapture"])
        .env("GRANARY_LOCAL_REPORT_TEST_CHILD", identity)
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(output.status.success(), "{output:?}");
    // A stale identity runs zero tests and still exits 0: require this one ran.
    assert!(
        String::from_utf8_lossy(&output.stdout).contains(&format!("test {identity} ... ok")),
        "{output:?}"
    );
    false
}

#[tokio::test]
async fn cat_receipts_follow_the_root_that_serves_the_file() {
    use std::sync::Arc;

    #[derive(Default)]
    struct Receipts(Mutex<Vec<u8>>);
    impl granary_client::LocalRecordWriter for Receipts {
        fn write_local(&self, record: &granary_client::LocalRecord) {
            // A degraded read also emits a warning on this channel.
            if record.as_bytes().starts_with(b"gran cat: pinned ") {
                self.0.lock().unwrap().extend(record.as_bytes());
            }
        }
    }
    if !in_local_report_child("degraded::cat_receipts_follow_the_root_that_serves_the_file") {
        return;
    }

    let reports = Arc::new(Receipts::default());
    granary_client::install_local_reports(reports.clone()).unwrap();
    let (remote, view) = published_volume().await;
    let trusted = anchor(key().public_key());
    let path = [manifest::Name::new(b"f".to_vec()).unwrap()];
    let root = GrainId::of(&view.root_bytes);
    let manifest = view.doc.manifest_root;
    let read = async |verifier: &RootVerifier, cache: Option<&mut Cache>, expected_root| {
        let mut bytes = Vec::new();
        let result = resolve_head_verified(
            &remote,
            volume().as_str(),
            verifier,
            &head_ctx(),
            cache,
            ResolveTarget::Cat {
                path: &path,
                expected_root,
            },
            &mut |_, grain| {
                assert!(
                    !reports.0.lock().unwrap().is_empty(),
                    "file bytes before receipt"
                );
                bytes.extend_from_slice(grain);
                Ok(())
            },
        )
        .await;
        let receipt = std::mem::take(&mut *reports.0.lock().unwrap());
        if let Ok(outcome) = &result {
            let actual = GrainId::of(&outcome.root_bytes);
            assert_eq!(bytes, b"a grain that never touched a disk");
            assert_eq!(receipt, format!("gran cat: pinned volume=seam-vol seq=1 root={actual} manifest-root={manifest}\n").as_bytes());
        } else {
            assert!(receipt.is_empty());
            assert!(bytes.is_empty());
        }
        result
    };
    for verifier in [&trusted, &RootVerifier::unverified()] {
        let scratch = ScratchDir::new();
        let mut cache = fresh_cache_with_room(&scratch);
        read(verifier, None, None).await.unwrap();
        read(verifier, Some(&mut cache), None).await.unwrap();
        read(verifier, Some(&mut cache), Some(root)).await.unwrap();
    }
    assert!(matches!(
        read(&anchor(&[1; 32]), None, Some(root)).await,
        Err(ResolveError::UnknownSigner { .. })
    ));

    // Keep the manifest and signing key fixed. Only the signed root changes.
    let scratch = ScratchDir::new();
    let mut cache = fresh_cache_with_room(&scratch);
    read(&trusted, Some(&mut cache), Some(root)).await.unwrap();
    assert_eq!(
        cache.read_anchor(&volume()).unwrap().map(|a| a.seq),
        Some(1)
    );
    assert_eq!(
        cache
            .get_root_bytes(&volume(), 1)
            .as_deref()
            .map(GrainId::of),
        Some(root),
        "the warm read must cache the original root before replacement"
    );
    remote.remove_root(volume().as_str(), 1);
    let mut draft = Draft {
        doc: view.doc,
        sheaf: view.sheaf,
    };
    draft.doc.timestamp.nanos = 1;
    let other = draft.store_signed_by(&remote, Some(&key())).await;
    let replacement = GrainId::of(&other.root_bytes);
    assert_ne!(root, replacement);
    read(&trusted, None, Some(replacement)).await.unwrap();
    assert!(matches!(
        read(&trusted, Some(&mut cache), Some(root)).await,
        Err(ResolveError::UnexpectedRoot { expected, actual }) if expected == root && actual == replacement
    ));

    remote.go_down();
    read(&trusted, Some(&mut cache), Some(root)).await.unwrap();
    assert!(matches!(
        read(&trusted, Some(&mut cache), Some(replacement)).await,
        Err(ResolveError::UnexpectedRoot { expected, actual }) if expected == replacement && actual == root
    ));
}

/// Test 3: never-silently-partial. One grain of a two-grain file is
/// evicted from the cache between the warm resolve and the degraded
/// one — the residency pre-flight must catch this BEFORE the sink
/// is ever called, not after streaming the first (cached) grain.
#[tokio::test]
async fn a_partially_cached_file_fails_not_truncates() {
    let (remote, _view, _grain_a, grain_b) = published_volume_two_grain_file().await;
    let trusted = anchor(key().public_key());
    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the warm resolve must succeed: {e}"));

    // Evict grain B's cached object directly off disk — the shape a
    // competing writer's own quota eviction leaves behind between the
    // warm resolve and the degraded one.
    let evicted = cached_object_path(&scratch, &grain_b);
    std::fs::remove_file(&evicted).unwrap_or_else(|e| panic!("{e}"));

    let dead = FakeRemote::default();
    dead.go_down();

    let mut sink_bytes: usize = 0;
    let path_name = manifest::Name::new(b"f".to_vec()).unwrap_or_else(|e| panic!("{e}"));
    let err = resolve_head_verified(
        &dead,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::Path(&[path_name]),
        &mut |_, bytes| {
            sink_bytes += bytes.len();
            Ok(())
        },
    )
    .await
    .expect_err("a partially cached file must fail, not truncate");

    match err {
        ResolveError::Degraded { missing, .. } => {
            assert!(
                missing.contains(&grain_b.to_string()),
                "expected the missing grain named, got {missing:?}"
            );
        }
        other => panic!("expected Degraded, got {other:?}"),
    }
    assert_eq!(sink_bytes, 0, "zero bytes may reach the sink");
}

/// Test 4: rule (c) — a degraded serve is always
/// announced, exactly once, naming the volume and the seq.
#[tokio::test]
async fn degraded_serves_are_announced() {
    let (remote, _warm_view) = published_volume().await;
    let trusted = anchor(key().public_key());
    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the warm resolve must succeed: {e}"));

    let dead = FakeRemote::default();
    dead.go_down();

    let capture = WarnCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let guard = tracing::subscriber::set_default(subscriber);
    let outcome = resolve_head_verified(
        &dead,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await;
    drop(guard);
    let outcome =
        outcome.unwrap_or_else(|e| panic!("the degraded resolve must still succeed: {e}"));

    let events = capture
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(
        events.len(),
        1,
        "exactly one degraded-read warning must fire per invocation, got {events:?}"
    );
    let event = &events[0];
    assert_eq!(
        event.volume.as_deref(),
        Some("<volume>"),
        "the telemetry warn must classify the volume, got {event:?}"
    );
    assert_eq!(
        event.seq,
        Some(outcome.seq),
        "the warn must name the seq being served, got {event:?}"
    );
    let age = event.age.clone().unwrap_or_default();
    assert!(
        age == "unknown" || age.parse::<i64>().is_ok(),
        "the warn must name a computed age or 'unknown', got {age:?}"
    );
}

/// Test 5: a no-hint anchor (`resolve_at` raises the
/// floor but never touches the hint) must report the
/// age as UNKNOWN, never a fabricated figure.
#[tokio::test]
async fn a_no_hint_anchor_produces_an_unknown_age_not_a_fabricated_one() {
    let (remote, _view) = published_volume().await;
    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    resolve_at(
        &remote,
        volume().as_str(),
        1,
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the warm resolve must succeed: {e}"));
    assert_eq!(
        cache.read_anchor(&volume()).unwrap().and_then(|a| a.hint),
        None,
        "resolve_at must never persist a hint — or this row proves nothing"
    );

    let dead = FakeRemote::default();
    dead.go_down();

    let capture = WarnCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let guard = tracing::subscriber::set_default(subscriber);
    let trusted = anchor(key().public_key());
    let outcome = resolve_head_verified(
        &dead,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await;
    drop(guard);
    outcome.unwrap_or_else(|e| panic!("the degraded resolve must still succeed: {e}"));

    let events = capture
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(events.len(), 1, "got {events:?}");
    assert_eq!(
        events[0].age.as_deref(),
        Some("unknown"),
        "a no-hint anchor must report an UNKNOWN age, never a fabricated figure, got {:?}",
        events[0]
    );
}

/// Test 6: the no-re-emit guard. Once a byte has reached the sink, a
/// LATER transport failure in the same resolve must surface as the
/// bare transport error and must NOT retry degraded — a retry would
/// re-run the whole resolve and write the already-sent prefix twice.
///
/// **This row was VACUOUS as first written.** It drove the KEYLESS
/// `resolve_head`, so once rule (e) landed the degraded fallback
/// refused at the `is_verifying()` gate regardless of the `emitted`
/// guard: deleting `!emitted` from `resolve_head_verified`'s trigger left
/// the whole suite green, because this was the only mid-emission
/// `go_down()` and it could never reach the guard. It now drives a
/// VERIFYING reader, so the guard is the ONLY thing standing between a
/// mid-emission transport failure and a degraded retry, and it has a
/// positive control: with the guard PRESENT the resolve surfaces
/// `Remote(_)` (no fallback); with it DELETED the fallback runs, its
/// whole-set residency pre-flight finds the deliberately-uncached content
/// and returns `Degraded { .. }` — a DIFFERENT error variant this row's
/// `matches!(Remote(_))` assertion catches. (Actual double-emission —
/// `sink_calls == 2` — additionally requires the pre-flight to pass, i.e.
/// resident content, which cannot coexist with a normal attempt that
/// fails on that same content; the pre-flight is the guard's outer layer
/// and rule (d)'s own rows are its control. This row pins the guard's
/// no-fallback behaviour, which the pre-flight does not.)
#[tokio::test]
async fn a_transport_failure_after_emission_started_does_not_retry_degraded() {
    let (remote, warm_view) = published_volume().await;
    let trusted = anchor(key().public_key());
    let bogus = manifest::Name::new(b"does-not-exist".to_vec()).unwrap_or_else(|e| panic!("{e}"));

    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);

    // Warm metadata + structure only, deliberately leaving content
    // UNCACHED: a Path target naming a file that does not exist still
    // runs the whole unconditional metadata/structure fetch before
    // failing at lookup (`emit_target`'s own doc).
    let warm_err = resolve_at(
        &remote,
        volume().as_str(),
        1,
        Some(&mut cache),
        ResolveTarget::Path(&[bogus]),
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a bogus path must fail lookup");
    assert!(
        matches!(warm_err, ResolveError::NoSuchTarget { .. }),
        "got {warm_err:?}"
    );

    // Seed the root + anchor floor by hand (public Cache API): the
    // bogus-path warm above never reaches resolve_at_verified_impl's
    // tail, which is the only place that would otherwise do it.
    cache.put_root_bytes(&volume(), 1, &warm_view.root_bytes);
    cache.raise_anchor(&volume(), Some(1), HintUpdate::Unchanged);

    let mut sink_calls = 0usize;
    let err = resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| {
            sink_calls += 1;
            if sink_calls == 1 {
                // The transport goes down ONLY once something has
                // already reached the sink (the tree's one structure
                // node, emitted before any content grain) — modelling a
                // failure mid-resolve, not one before it ever started.
                remote.go_down();
            }
            Ok(())
        },
    )
    .await
    .expect_err("the content fetch must fail once the transport goes down");

    assert!(
        matches!(err, ResolveError::Remote(_)),
        "a transport failure AFTER emission started must surface as the bare transport error, \
         never retried degraded (a retry would return Degraded here — the mutant tell). got {err:?}"
    );
    assert_eq!(
        sink_calls, 1,
        "the sink must have been fed exactly the one structure-node prefix, never twice"
    );
}

/// Test 7: an explicit seq is a COMMAND, never a
/// recovery — `resolve_at_verified` must never fall back to the
/// cache, even with a fully populated one and a dead transport.
#[tokio::test]
async fn an_explicit_seq_never_degrades() {
    let (remote, _warm_view) = published_volume().await;
    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    resolve_at(
        &remote,
        volume().as_str(),
        1,
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the warm resolve must succeed: {e}"));

    remote.go_down();

    let err = resolve_at_verified(
        &remote,
        volume().as_str(),
        1,
        &RootVerifier::unverified(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("an explicit seq must never fall back to the cache");

    assert!(
        matches!(err, ResolveError::Remote(_)),
        "expected the bare transport error, got {err:?}"
    );
}

/// Test 8: ancestor-chain coverage. A degraded read of a `seq >=
/// 2` volume must walk `check_chain`'s ancestor loop ENTIRELY
/// from the cache — this fails loudly (an `Err`, not `Ok`) if
/// ancestor reads bypass the cache, since `remote` cannot answer anything.
#[tokio::test]
async fn a_degraded_read_walks_the_ancestor_chain_entirely_from_the_cache() {
    let (remote, _roots) = published_volume_chain(2).await;
    let trusted = anchor(key().public_key());

    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the warm resolve must succeed: {e}"));

    remote.go_down();

    let outcome = resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("a degraded read of a chained volume must still resolve: {e}"));

    assert_eq!(outcome.seq, 2);
}

/// Test 9: a degraded read whose ANCESTOR root (not the head's
/// own) is absent from the cache must fail as `Degraded`, never
/// `ChainBroken` — `ChainBroken` is a claim about the volume's own
/// history that a degraded cache miss has no standing to make.
#[tokio::test]
async fn a_degraded_read_with_a_missing_ancestor_root_is_degraded_not_chain_broken() {
    let (remote, _roots) = published_volume_chain(2).await;
    let trusted = anchor(key().public_key());

    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the warm resolve must succeed: {e}"));

    // Evict the ANCESTOR (seq 1) root directly off disk.
    let path = cached_root_path(&scratch, 1);
    std::fs::remove_file(&path).unwrap_or_else(|e| panic!("{e}"));

    remote.go_down();

    let err = resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a missing ancestor root must fail the degraded read");

    match err {
        ResolveError::Degraded { missing, .. } => {
            assert!(
                missing.contains("seq 1"),
                "expected the missing ancestor named, got {missing:?}"
            );
        }
        other => panic!("expected Degraded, not e.g. ChainBroken, got {other:?}"),
    }
}

/// Test 10: the transport-down predicate. A NON-transport
/// `RootStoreError` — the store ANSWERED, it just refused the response
/// — must never trigger a degraded attempt: it surfaces unchanged.
#[tokio::test]
async fn a_non_transport_error_does_not_trigger_a_degraded_attempt() {
    let (remote, _view) = published_volume().await;
    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    resolve_head(
        &remote,
        volume().as_str(),
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the warm resolve must succeed: {e}"));

    remote.refuse_with(RootStoreError::RefusedResponse {
        reason: "test: oversized response".to_owned(),
        kind: RefusalKind::OverCap,
    });

    let err = resolve_head(
        &remote,
        volume().as_str(),
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a RefusedResponse must not be swallowed into a degraded serve");

    assert!(
        matches!(
            err,
            ResolveError::Remote(RootStoreError::RefusedResponse { .. })
        ),
        "expected RefusedResponse to surface unchanged (never Degraded, never a silent cache \
         serve), got {err:?}"
    );
}

// ------------------------------------------------ degraded-fallback rows

/// Rule (e)'s own positive control. A KEYLESS reader with a
/// FULLY WARM cache and a dead transport must get the ORIGINAL
/// transport error, never a degraded serve, with the refusal announced
/// exactly once — and the warning must not claim a cached head exists
/// (the gate runs before `read_anchor` ever executes, so `event.seq` is
/// never set here, unlike `announce_degraded`'s own warn). This is
/// exactly the fixture an unpatched `resolve_head_degraded` served
/// content from before this gate existed.
#[tokio::test]
async fn a_keyless_reader_never_degrades_even_with_a_warm_cache() {
    let (remote, _view) = published_volume().await;
    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    resolve_head(
        &remote,
        volume().as_str(),
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the warm resolve must succeed: {e}"));

    let dead = FakeRemote::default();
    dead.go_down();

    let capture = WarnCapture::default();
    let guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(capture.clone()));
    let mut sink_bytes = 0usize;
    let err = resolve_head(
        &dead,
        volume().as_str(),
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, b| {
            sink_bytes += b.len();
            Ok(())
        },
    )
    .await
    .expect_err("a keyless reader must never degrade, even from a fully warm cache");
    drop(guard);

    assert!(
        matches!(err, ResolveError::Remote(_)),
        "expected the ORIGINAL transport error unchanged, got {err:?}"
    );
    assert_eq!(
        sink_bytes, 0,
        "no cache-dir content may reach the sink either"
    );

    let events = capture
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(
        events.len(),
        1,
        "the refusal must be announced exactly once, got {events:?}"
    );
    assert_eq!(
        events[0].volume.as_deref(),
        Some("<volume>"),
        "the telemetry refusal warn must classify the volume, got {:?}",
        events[0]
    );
    assert_eq!(
        events[0].seq, None,
        "the refusal runs BEFORE read_anchor, so it must never name a seq — that would claim a \
         cached head exists when the gate has not looked yet, got {:?}",
        events[0]
    );
}

/// Rejects the "serve the newest cached root"
/// degenerate: the degraded candidate IS the anchor floor,
/// never whatever else happens to be sitting in the cache. Honestly
/// reachable: a crash between `Cache::put_root_bytes(vol, 2, ..)` and
/// the following `Cache::raise_anchor(vol, Some(2), ..)` leaves exactly
/// this state — seq 2's root cached and authentic, but the floor never
/// moved past seq 1.
#[tokio::test]
async fn a_cache_with_two_authentic_roots_serves_the_anchor_not_the_newest() {
    let (remote, roots) = published_volume_chain(2).await;
    let trusted = anchor(key().public_key());

    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    // Warm at seq 1 ONLY: caches seq 1's full content/metadata and
    // raises the anchor floor to 1.
    resolve_at_verified(
        &remote,
        volume().as_str(),
        1,
        &trusted,
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the warm resolve at seq 1 must succeed: {e}"));
    assert_eq!(
        cache.read_anchor(&volume()).unwrap().map(|a| a.seq),
        Some(1)
    );

    // The other half of the modelled crash: seq 2's AUTHENTIC root
    // bytes land in the cache (as a real client's own `put_root_bytes`
    // call would put them), but nothing ever raises the anchor past 1.
    cache.put_root_bytes(&volume(), 2, &roots[1]);
    assert!(
        cache.get_root_bytes(&volume(), 2).is_some(),
        "seq 2's root must actually be cached for this row to test anything"
    );

    let dead = FakeRemote::default();
    dead.go_down();

    let outcome = resolve_head_verified(
        &dead,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("a degraded read at the anchor floor must succeed: {e}"));

    assert_eq!(
        outcome.seq, 1,
        "the degraded candidate is the ANCHOR, not the newest cached root — serving seq 2 here \
         would serve a seq the anchor never accepted"
    );
}

/// A missing ANCHOR root must return the
/// ORIGINAL transport error, never a walk down to an older seq the
/// cache still holds. Select only the anchor's seq: `Some(a) =>
/// candidate a.seq`, and `cache.get_root_bytes(vol, a.seq)` must be
/// `Some` or the original error returns — there is no second attempt at
/// a lower seq.
#[tokio::test]
async fn a_missing_anchor_root_never_walks_down_to_an_older_cached_seq() {
    let (remote, _roots) = published_volume_chain(2).await;
    let trusted = anchor(key().public_key());

    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    // A normal warm resolve at the head (seq 2): caches BOTH seq 1
    // (check_chain's ancestor walk) and seq 2 (the head), and raises
    // the anchor floor to 2.
    resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the warm resolve must succeed: {e}"));
    assert_eq!(
        cache.read_anchor(&volume()).unwrap().map(|a| a.seq),
        Some(2)
    );
    assert!(
        cache.get_root_bytes(&volume(), 1).is_some(),
        "seq 1 must be cached too, or this row cannot tell a refusal from a starved fixture"
    );

    // Evict ONLY the anchor's own root (seq 2) — seq 1 stays cached and
    // authentic.
    let path = cached_root_path(&scratch, 2);
    std::fs::remove_file(&path).unwrap_or_else(|e| panic!("{e}"));

    let dead = FakeRemote::default();
    dead.go_down();

    let err = resolve_head_verified(
        &dead,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a missing anchor root must fail, never walk down to an older cached seq");

    assert!(
        matches!(err, ResolveError::Remote(_)),
        "expected the ORIGINAL transport error, never Degraded and never a seq-1 fallback, got \
         {err:?}"
    );
}

/// Degraded-read fix, item D row 6 — pins that the residency pre-flight is
/// HASH-VERIFIED (`Cache::get`), not a `stat`. Confirmed against the
/// mutant this row exists to kill: a `symlink_metadata().is_file()`
/// presence probe in `residency_preflight`'s place passes every OTHER
/// row in this suite and still truncates for real.
#[tokio::test]
async fn a_corrupt_cached_grain_is_a_miss_not_a_truncation() {
    let (remote, _view, _grain_a, grain_b) = published_volume_two_grain_file().await;
    let trusted = anchor(key().public_key());
    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("warm: {e}"));

    // CORRUPT, not absent, and the SAME LENGTH: a size or presence check
    // passes this, only a hash check catches it.
    let object_path = cached_object_path(&scratch, &grain_b);
    let honest = std::fs::read(&object_path).unwrap_or_else(|e| panic!("{e}"));
    let mut corrupt = honest.clone();
    let Some(first_byte) = corrupt.first_mut() else {
        panic!("the fixture grain must be non-empty for a flipped bit to mean anything");
    };
    *first_byte ^= 0xff;
    assert_eq!(corrupt.len(), honest.len(), "same length, one flipped bit");
    // The cache writes objects `0444`; `remove_file` first —
    // deleting an entry needs write access to the DIRECTORY, not the
    // file — then a fresh `write` creates a new, writable file at the
    // same path. A bare overwrite of the existing 0444 file fails with
    // EACCES before the plant ever lands.
    std::fs::remove_file(&object_path).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(&object_path, &corrupt).unwrap_or_else(|e| panic!("{e}"));

    let dead = FakeRemote::default();
    dead.go_down();
    let mut sink_bytes = 0usize;
    let name = manifest::Name::new(b"f".to_vec()).unwrap_or_else(|e| panic!("{e}"));
    let err = resolve_head_verified(
        &dead,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::Path(&[name]),
        &mut |_, b| {
            sink_bytes += b.len();
            Ok(())
        },
    )
    .await
    .expect_err("a corrupt cached grain must fail the degraded read");
    assert!(
        matches!(err, ResolveError::Degraded { .. }),
        "a corrupt object must be a pre-flight MISS (Degraded), not a wire fall-through; got \
         {err:?}"
    );
    assert_eq!(sink_bytes, 0, "zero bytes may reach the sink");
}

/// A clock a fixed hour past [`now`], so a test can assert the
/// announced age is a COMPUTED elapsed figure and not any constant.
struct ClockPlusHour;

impl Clock for ClockPlusHour {
    fn now(&self) -> Timestamp {
        Timestamp {
            secs: now().secs + 3600,
            nanos: 0,
        }
    }
}

/// Degraded-read fix, item D row 7 — `degraded_serves_are_announced`'s own age
/// assertion (`age == "unknown" || age.parse::<i64>().is_ok()`) is
/// VACUOUS: it holds for every implementation, including one that
/// always reports `"unknown"` or any other valid integer. This row pins
/// the exact computed value instead.
#[tokio::test]
async fn the_announced_age_is_the_computed_elapsed_seconds() {
    let (remote, _view) = published_volume().await;
    let trusted = anchor(key().public_key());
    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("warm: {e}"));
    let stamp = cache
        .read_anchor(&volume())
        .unwrap()
        .and_then(|a| a.hint)
        .unwrap_or_else(|| panic!("the warm resolve must persist a hint"))
        .stamp_secs;

    let dead = FakeRemote::default();
    dead.go_down();
    let later = HeadContext::new(Box::new(ClockPlusHour), Box::new(SeededRng::new(1)));
    let capture = WarnCapture::default();
    let guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(capture.clone()));
    let outcome = resolve_head_verified(
        &dead,
        volume().as_str(),
        &trusted,
        &later,
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await;
    drop(guard);
    outcome.unwrap_or_else(|e| panic!("the degraded resolve must succeed: {e}"));

    let events = capture
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(events.len(), 1, "got {events:?}");
    let expected = (now().secs + 3600 - stamp).to_string();
    assert_eq!(
        events[0].age.as_deref(),
        Some(expected.as_str()),
        "the age must be the COMPUTED elapsed seconds, never a constant; got {:?}",
        events[0]
    );
}

/// `Unavailable` (a `503`) is the store ANSWERING, so it must SURFACE
/// to the caller, never trigger a stale degraded serve. Degrading on a
/// `503` let an UNAUTHENTICATED load-shed — or a rolling-deploy drain —
/// silently pin
/// every warm-cache verifying reader to its stale anchor seq, and it
/// contradicted the requirement that a `503` is a read RESPONSE
/// the fetcher's AIMD handles, then surfaces. This is now the NEGATIVE
/// control that `Unavailable` sits on `is_transport_down`'s `false` side:
/// a one-line regression moving it back to `true` fails here. The warm
/// cache is fully populated, so ONLY the classification — not a cache
/// miss — decides the outcome. [`a_degraded_read_recovers_from_elapsed`]
/// and the `Backend`-via-`go_down` rows are the TRUE side's positive
/// controls.
#[tokio::test]
async fn an_unavailable_response_surfaces_not_degrades() {
    let (remote, _view) = published_volume().await;
    let trusted = anchor(key().public_key());
    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("warm: {e}"));

    remote.refuse_with(RootStoreError::Unavailable {
        operation: "GET root",
        status: 503,
    });

    let err = resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a 503 is the store answering; it must surface, not serve a stale cache seq");
    assert!(
        matches!(
            err,
            ResolveError::Remote(RootStoreError::Unavailable { .. })
        ),
        "the 503 must surface UNCHANGED as the transport error, never be papered over by a \
         degraded serve; got {err:?}"
    );
}

/// `Elapsed` (a wedged peer cut by its own per-seam deadline) is the
/// store producing NO answer, so it stays on `is_transport_down`'s TRUE
/// side and DOES recover degraded — the positive control that a
/// no-answer transport failure still degrades, paired with the
/// `Backend`-via-`go_down` rows. Contrast
/// [`an_unavailable_response_surfaces_not_degrades`], the answered-`503`
/// case that must NOT degrade.
#[tokio::test]
async fn a_degraded_read_recovers_from_elapsed() {
    let (remote, _view) = published_volume().await;
    let trusted = anchor(key().public_key());
    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("warm: {e}"));

    remote.refuse_with(RootStoreError::Elapsed {
        operation: "GET root",
        after: std::time::Duration::from_secs(30),
    });

    let outcome = resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("Elapsed must trigger a real degraded serve, got Err: {e}"));
    assert_eq!(outcome.seq, 1);
}

/// Degraded-read fix, item E — rule (d) for `WholeTree` specifically.
/// `a_partially_cached_file_fails_not_truncates` uses `ResolveTarget::
/// Path`, the one target that emits NOTHING before `emit_file` runs.
/// `WholeTree` emits every structure node before any file, so a
/// per-file pre-flight alone cannot keep its sink clean: a degraded
/// `WholeTree` runs the whole-set `residency_preflight` before its
/// first sink call. That row's `assert_eq!(sink_bytes, 0)` exercises
/// only `Path`; this row is `WholeTree`'s own proof.
#[tokio::test]
async fn a_degraded_whole_tree_partial_emits_no_bytes() {
    let (remote, _view, _grain_a, grain_b) = published_volume_two_grain_file().await;
    let trusted = anchor(key().public_key());
    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);
    resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("warm: {e}"));
    std::fs::remove_file(cached_object_path(&scratch, &grain_b)).unwrap_or_else(|e| panic!("{e}"));

    let dead = FakeRemote::default();
    dead.go_down();
    let mut sink_bytes = 0usize;
    let err = resolve_head_verified(
        &dead,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, b| {
            sink_bytes += b.len();
            Ok(())
        },
    )
    .await
    .expect_err("a partially cached tree must fail");
    assert!(matches!(err, ResolveError::Degraded { .. }), "got {err:?}");
    assert_eq!(
        sink_bytes, 0,
        "rule (d): zero bytes may reach the sink on a degraded partial, WholeTree included"
    );
}

/// A degraded read keeps every grain its residency check has seen, also when
/// a listed and an unlisted grain together, or one alone, exceed the quota.
#[tokio::test]
async fn a_degraded_read_keeps_its_own_grains_over_quota() {
    let name = manifest::Name::new(b"f".to_vec()).unwrap_or_else(|e| panic!("{e}"));
    let path = [name];
    for whole_tree in [false, true] {
        for one_alone in [false, true] {
            let (remote, _view, grain_a, grain_b) = published_volume_two_grain_file().await;
            let trusted = anchor(key().public_key());
            let scratch = ScratchDir::new();
            let mut cache = fresh_cache_with_room(&scratch);
            resolve_head_verified(
                &remote,
                volume().as_str(),
                &trusted,
                &head_ctx(),
                Some(&mut cache),
                ResolveTarget::WholeTree,
                &mut |_, _| Ok(()),
            )
            .await
            .unwrap_or_else(|e| panic!("warm: {e}"));

            // A corrupt read drops grain B from the index. Its honest bytes
            // then return to disk without an index entry.
            let object_path = cached_object_path(&scratch, &grain_b);
            let body_a = cache.get(&grain_a).unwrap_or_else(|| panic!("grain A"));
            let body_b = std::fs::read(&object_path).unwrap_or_else(|e| panic!("{e}"));
            std::fs::remove_file(&object_path).unwrap_or_else(|e| panic!("{e}"));
            std::fs::write(&object_path, b"corrupt").unwrap_or_else(|e| panic!("{e}"));
            assert!(cache.get(&grain_b).is_none());
            std::fs::write(&object_path, &body_b).unwrap_or_else(|e| panic!("{e}"));
            cache.close().unwrap_or_else(|e| panic!("{e}"));

            let quota = if one_alone {
                body_b.len() - 1
            } else {
                body_a.len() + body_b.len() - 1
            } as u64;
            // The open trims the index to the quota. The trimmed objects then
            // return to disk without an index entry, as after a failed unlink.
            let objects = cached_objects(&scratch);
            let mut cache = Cache::open_with_free_space(
                &scratch.0,
                quota,
                &cache_origin(),
                Box::new(FixedFreeSpace),
            )
            .unwrap_or_else(|e| panic!("{e}"));
            for (path, bytes) in objects.iter().filter(|(path, _)| !path.exists()) {
                std::fs::write(path, bytes).unwrap_or_else(|e| panic!("{e}"));
            }
            let dead = FakeRemote::default();
            dead.go_down();
            let target = if whole_tree {
                ResolveTarget::WholeTree
            } else {
                ResolveTarget::Path(&path)
            };
            let mut grains = Vec::new();
            resolve_head_verified(
                &dead,
                volume().as_str(),
                &trusted,
                &head_ctx(),
                Some(&mut cache),
                target,
                &mut |id, bytes| {
                    if id == grain_a || id == grain_b {
                        grains.push(bytes.to_vec());
                    }
                    Ok(())
                },
            )
            .await
            .unwrap_or_else(|e| {
                panic!("degraded, whole_tree={whole_tree} one_alone={one_alone}: {e}")
            });
            assert_eq!(grains, [body_a, body_b]);

            // The next insert returns the index to the quota.
            let new = GrainId::of(b"x");
            cache.insert(&new, b"x");
            assert_eq!(cache.get(&new).as_deref(), Some(b"x".as_slice()));
            let BundleCache::Writer { total_bytes, .. } = cache.bundle_projection() else {
                panic!("expected writer mode");
            };
            assert!(total_bytes <= quota, "{total_bytes} over {quota}");
        }
    }
}
