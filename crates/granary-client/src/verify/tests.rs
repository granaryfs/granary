// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::verify` — `gran verify`'s store/cache walk and
//! re-hash against content address.
//!
//! Out-of-line: `granary-client`'s non-test artifact has other
//! workspace crates depending on it (`granary-sim`,
//! `granary-server`, `granary-cli`) and its own `tests/` directory
//! (`crates/granary-client/tests/`), so the module's own tests move
//! out of the parent file while it keeps its path and declares
//! `#[cfg(test)] mod tests;` — the sibling-directory form.
#![cfg(test)]
#![expect(
    clippy::disallowed_methods,
    reason = "test module: fixtures use bare fs calls on their own scratch directories; disallowed_methods has no allow-in-tests knob"
)]

use super::*;
use crate::cache::empty_journal_bytes;
use granary_core::cacheindex;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

// ------------------------------------------------------- output format

#[test]
fn percent_encoding_leaves_the_safe_set_untouched() {
    let path = b"objects/ab/cdef.file_name-1".to_vec();
    assert_eq!(percent_encode_path(&path), "objects/ab/cdef.file_name-1");
}

/// A filename containing a TAB and a NEWLINE
/// must not inject a field or a line into the output.
#[test]
fn a_tab_and_a_newline_in_a_filename_do_not_break_the_line_format() {
    let mut path = b"objects/ab/".to_vec();
    path.extend_from_slice(b"cd\tef\n01");
    let f = finding(FindingKind::Foreign, path, "-", "-");
    let line = encode_finding_line(&f);
    assert!(
        !line.contains('\t') || line.matches('\t').count() == 3,
        "the encoded path must contribute no extra tabs beyond the three FIELD \
         separators: {line:?}"
    );
    assert!(
        !line.contains('\n'),
        "the encoded path must contribute no newline at all: {line:?}"
    );
    let fields: Vec<&str> = line.split('\t').collect();
    assert_eq!(
        fields.len(),
        4,
        "exactly four tab-separated fields, regardless of filename content: {line:?}"
    );
    assert!(
        fields[1].contains("%09") && fields[1].contains("%0A"),
        "the tab and newline bytes must be percent-encoded in the path field: {line:?}"
    );
}

#[test]
fn percent_encoding_is_reversible_over_arbitrary_bytes() {
    let path: Vec<u8> = (0u8..=255).collect();
    let encoded = percent_encode_path(&path);
    // Decode it back by hand and compare.
    let mut decoded = Vec::new();
    let bytes = encoded.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or_else(|e| panic!("{e}"));
            decoded.push(u8::from_str_radix(hex, 16).unwrap_or_else(|e| panic!("{e}")));
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    assert_eq!(decoded, path);
}

// -------------------------------------------------------------- fixtures

struct ScratchDir(std::path::PathBuf);

impl ScratchDir {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        #[expect(
            clippy::disallowed_methods,
            reason = "test module: fixtures use bare fs calls on their own scratch directories; disallowed_methods has no allow-in-tests knob"
        )]
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap_or_else(|e| panic!("{e}"))
            .join(format!(
                "granary-verify-test-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .unwrap_or_else(|e| panic!("{e}"));
        Self(dir)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cache_origin() -> crate::cache::CacheOrigin {
    crate::cache::CacheOrigin {
        endpoint_url: "https://example.invalid/".to_owned(),
        pin_set_digest: [0x11; 32],
        root_key_id: None,
    }
}

/// Write a well-formed object directly under `<root>/objects/`,
/// bypassing `Store`/`Cache` entirely — the walk must find it by
/// filesystem shape alone. Returns its `GrainId`.
fn write_object(root: &Path, bytes: &[u8]) -> GrainId {
    let id = GrainId::of(bytes);
    let hex = id.digest_hex();
    let fanout = &hex[..2];
    fs::create_dir_all(root.join("objects").join(fanout)).unwrap_or_else(|e| panic!("{e}"));
    fs::write(root.join("objects").join(fanout).join(&hex), bytes)
        .unwrap_or_else(|e| panic!("{e}"));
    id
}

/// Anchor `root` the way `gran verify` does.
fn anchored(root: &Path) -> VerifyRoot {
    VerifyRoot::open_following(root).unwrap_or_else(|e| panic!("{e}"))
}

/// [`classify_object_file`] on the leaf at `path`, opened relative to its
/// held fanout directory the way the walk opens it.
fn classify_path(
    path: &Path,
    claimed: GrainId,
    err: &mut impl Write,
    rel_for_log: &[u8],
) -> ScanOutcome {
    let parent = path
        .parent()
        .unwrap_or_else(|| panic!("{} has no parent", path.display()));
    let fanout = crate::fsguard::at::anchor(parent, false).unwrap_or_else(|e| panic!("{e}"));
    let name = path
        .file_name()
        .unwrap_or_else(|| panic!("{} has no name", path.display()));
    classify_object_file(&fanout, name, claimed, err, rel_for_log)
}

/// The exit code, stdout and stderr of `verify` writing to two buffers.
fn capture(verify: impl FnOnce(&mut Vec<u8>, &mut Vec<u8>) -> u8) -> (u8, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = verify(&mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

fn run_capture(root: &Path) -> (u8, String, String) {
    capture(|out, err| run_verify_with(root, out, err))
}

// --------------------------------------------------- classify_object_file

#[test]
fn a_healthy_object_is_hashed_with_matching_digests() {
    let dir = ScratchDir::new();
    let id = write_object(&dir.0, b"healthy bytes");
    let hex = id.digest_hex();
    let path = dir.0.join("objects").join(&hex[..2]).join(&hex);
    let mut err = Vec::new();
    let outcome = classify_path(&path, id, &mut err, b"objects/xx/yy");
    match outcome {
        ScanOutcome::Hashed {
            claimed,
            actual_digest,
            actual_size,
        } => {
            assert_eq!(claimed, id);
            assert_eq!(actual_digest, id);
            assert_eq!(actual_size, "healthy bytes".len() as u64);
        }
        other => panic!("expected Hashed, got {other:?}"),
    }
    assert!(err.is_empty());
}

#[test]
fn a_corrupted_object_hashes_to_a_different_digest_than_claimed() {
    let dir = ScratchDir::new();
    let id = write_object(&dir.0, b"original bytes");
    let hex = id.digest_hex();
    let path = dir.0.join("objects").join(&hex[..2]).join(&hex);
    fs::write(&path, b"tampered!").unwrap_or_else(|e| panic!("{e}"));
    let mut err = Vec::new();
    let outcome = classify_path(&path, id, &mut err, b"objects/xx/yy");
    match outcome {
        ScanOutcome::Hashed {
            claimed,
            actual_digest,
            ..
        } => {
            assert_eq!(claimed, id);
            assert_ne!(actual_digest, id, "tampered content must hash differently");
        }
        other => panic!("expected Hashed (with mismatched digests), got {other:?}"),
    }
}

#[test]
fn an_oversized_object_is_classified_oversized_not_hashed() {
    let dir = ScratchDir::new();
    let bytes = vec![b'x'; usize::try_from(META_MAX_BYTES).unwrap_or(usize::MAX) + 1];
    let id = write_object(&dir.0, &bytes);
    let hex = id.digest_hex();
    let path = dir.0.join("objects").join(&hex[..2]).join(&hex);
    let mut err = Vec::new();
    let outcome = classify_path(&path, id, &mut err, b"objects/xx/yy");
    assert!(
        matches!(outcome, ScanOutcome::Oversized { .. }),
        "expected Oversized, got {outcome:?}"
    );
}

/// A path that never existed (simulating "vanished between
/// enumeration and open") must classify as `Vanished`, never
/// `Foreign` — and must note it on stderr, never emit a finding.
#[test]
fn a_vanished_path_is_classified_vanished_and_logged() {
    let dir = ScratchDir::new();
    let id = GrainId::of(b"never existed");
    let mut err = Vec::new();
    let outcome = classify_path(
        &dir.0.join("nonexistent"),
        id,
        &mut err,
        b"objects/ab/nonexistent",
    );
    assert!(matches!(outcome, ScanOutcome::Vanished));
    assert!(
        String::from_utf8_lossy(&err).contains("vanished"),
        "must diagnose the vanish on stderr"
    );
}

#[test]
fn scan_objects_marks_a_non_hex_name_and_a_mismatched_fanout_as_foreign() {
    let dir = ScratchDir::new();
    fs::create_dir_all(dir.0.join("objects").join("ab")).unwrap_or_else(|e| panic!("{e}"));
    fs::write(dir.0.join("objects").join("ab").join("not-a-digest"), b"x")
        .unwrap_or_else(|e| panic!("{e}"));
    // A well-formed 64-hex name, but filed under the WRONG fanout dir.
    let id = GrainId::of(b"fanout mismatch victim");
    let hex = id.digest_hex();
    fs::write(dir.0.join("objects").join("ab").join(&hex), b"anything")
        .unwrap_or_else(|e| panic!("{e}"));
    // A foreign top-level entry directly under objects/.
    fs::write(dir.0.join("objects").join("stray.txt"), b"y").unwrap_or_else(|e| panic!("{e}"));

    let mut err = Vec::new();
    let entries = scan_objects(&anchored(&dir.0), &mut err).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        entries.len(),
        3,
        "all three foreign entries must be reported"
    );
    assert!(
        entries
            .iter()
            .all(|e| matches!(e.outcome, ScanOutcome::Foreign { claimed: None })),
        "every one of these must classify as Foreign with no derivable id (a malformed \
         name or a fanout mismatch never yields a real, indexable grain id)"
    );
}

// ------------------------------------------------------------- store mode

/// The spec-named negative, for a STORE root: a corrupted object
/// produces a finding line and exit 1 — and, per the store/cache
/// deletion asymmetry, the file is NEVER deleted (the store may
/// hold the sole copy).
#[test]
fn verify_reports_a_flipped_byte_and_exits_one_for_a_store() {
    let dir = ScratchDir::new();
    crate::store::Store::open(&dir.0).unwrap_or_else(|e| panic!("{e}"));
    let id = write_object(&dir.0, b"store object bytes");
    let hex = id.digest_hex();
    let path = dir.0.join("objects").join(&hex[..2]).join(&hex);
    // The store writes objects 0444 — chmod writable before tampering.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap_or_else(|e| panic!("{e}"));
    let mut bytes = fs::read(&path).unwrap_or_else(|e| panic!("{e}"));
    if let Some(b) = bytes.last_mut() {
        *b ^= 0xFF;
    }
    fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{e}"));

    let (code, out, _err) = run_capture(&dir.0);
    assert_eq!(code, 1, "a corrupted object must exit 1");
    assert!(out.starts_with("corrupt\t"), "got {out:?}");
    assert!(path.exists(), "a store must NEVER delete a corrupt object");
}

/// Findings that cannot be written to `out` are cannot-complete, exit 2,
/// with one line on `err`: neither clean (0) nor findings (1) is true of
/// what the caller received. A clean run writes and flushes nothing, so it
/// still exits 0 on a writer whose writes and flushes all fail.
#[test]
fn findings_that_cannot_be_written_exit_two_with_the_reason() {
    struct Failing;
    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }
    // A writer that takes the findings and fails to deliver them on flush.
    struct FailsOnFlush;
    impl Write for FailsOnFlush {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }
    let dir = ScratchDir::new();
    crate::store::Store::open(&dir.0).unwrap_or_else(|e| panic!("{e}"));
    let id = write_object(&dir.0, b"store object bytes");
    let mut err = Vec::new();
    assert_eq!(
        run_verify_with(&dir.0, &mut Failing, &mut err),
        0,
        "a clean store writes nothing"
    );
    let hex = id.digest_hex();
    let path = dir.0.join("objects").join(&hex[..2]).join(&hex);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap_or_else(|e| panic!("{e}"));
    fs::write(&path, b"not the object").unwrap_or_else(|e| panic!("{e}"));
    let mut err = Vec::new();
    assert_eq!(run_verify_with(&dir.0, &mut Failing, &mut err), 2);
    let mut flush_err = Vec::new();
    assert_eq!(
        run_verify_with(&dir.0, &mut FailsOnFlush, &mut flush_err),
        2
    );
    assert!(
        String::from_utf8_lossy(&flush_err).starts_with("gran verify: cannot write findings"),
        "{flush_err:?}"
    );
    let err = String::from_utf8_lossy(&err);
    assert!(
        err.starts_with("gran verify: cannot write findings to stdout: "),
        "{err:?}"
    );
    assert_eq!(err.lines().count(), 1, "{err:?}");
}

/// Creates a store with one healthy object for the exit-status tests.
fn store_with_healthy_object() -> ScratchDir {
    let dir = ScratchDir::new();
    crate::store::Store::open(&dir.0).unwrap_or_else(|e| panic!("{e}"));
    write_object(&dir.0, b"one healthy object");
    dir
}

#[test]
fn a_clean_store_exits_zero() {
    let dir = store_with_healthy_object();
    let (code, out, _err) = run_capture(&dir.0);
    assert_eq!(code, 0);
    assert!(out.is_empty());
}

/// The history record is no part of what verify reads, whatever is there.
#[test]
fn a_store_with_an_unusable_history_exits_zero() {
    for case in crate::store::UNUSABLE {
        let dir = store_with_healthy_object();
        let _planted = crate::store::plant_unusable(&dir.0, case);
        let (code, out, err) = run_capture(&dir.0);
        assert_eq!((code, out.as_str()), (0, ""), "{case}: {err}");
    }
}

/// Degenerate construction: `objects/` exists but is a REGULAR FILE,
/// not a directory — opening it as a directory fails with a
/// non-`NotFound` error. This must be cannot-open (exit 2), never a silent clean
/// (exit 0): a store whose object tree cannot even be listed has
/// told verify nothing, and a `0` exit would claim it told verify
/// everything was fine.
#[test]
fn an_objects_dir_that_is_a_regular_file_is_a_refusal_not_a_silent_clean() {
    let dir = ScratchDir::new();
    crate::store::Store::open(&dir.0).unwrap_or_else(|e| panic!("{e}"));
    fs::remove_dir_all(dir.0.join("objects")).unwrap_or_else(|e| panic!("{e}"));
    fs::write(dir.0.join("objects"), b"not a directory").unwrap_or_else(|e| panic!("{e}"));

    let (code, out, err) = run_capture(&dir.0);
    assert_eq!(
        code, 2,
        "an unenumerable objects/ must be a refusal, never a silent clean: out={out:?} \
         err={err:?}"
    );
    assert!(
        out.is_empty(),
        "a refusal must never print findings as if the walk had completed: {out:?}"
    );
}

// ------------------------------------------------------------- cache mode

#[test]
fn a_clean_tree_exits_zero() {
    let dir = ScratchDir::new();
    let mut cache =
        Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}"));
    let (id, bytes) = (GrainId::of(b"clean object"), b"clean object".to_vec());
    cache.insert(&id, &bytes);
    cache.close().unwrap_or_else(|e| panic!("{e}"));

    let (code, out, _err) = run_capture(&dir.0);
    assert_eq!(code, 0, "a clean cache must exit 0; stdout was {out:?}");
    assert!(out.is_empty());
}

/// The spec-named negative for a CACHE root: a corrupted object
/// produces a `corrupt` finding line and exits 1 — and is LEFT ON
/// DISK, byte-identical. That last clause is the inverse of what
/// this test asserted before the diagnostic-only decision, when a
/// cache DELETED a corrupt object because it is refetchable; it is
/// now the headline proof of the decision itself.
#[test]
fn verify_reports_a_flipped_byte_and_exits_one() {
    let dir = ScratchDir::new();
    let mut cache =
        Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}"));
    let (id, bytes) = (GrainId::of(b"corrupt me"), b"corrupt me".to_vec());
    cache.insert(&id, &bytes);
    cache.close().unwrap_or_else(|e| panic!("{e}"));

    let hex = id.digest_hex();
    let path = dir.0.join("objects").join(&hex[..2]).join(&hex);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap_or_else(|e| panic!("{e}"));
    let mut on_disk = fs::read(&path).unwrap_or_else(|e| panic!("{e}"));
    if let Some(b) = on_disk.last_mut() {
        *b ^= 0xFF;
    }
    fs::write(&path, &on_disk).unwrap_or_else(|e| panic!("{e}"));

    let (code, out, _err) = run_capture(&dir.0);
    assert_eq!(code, 1, "got stdout {out:?}");
    assert!(out.starts_with("corrupt\t"), "got {out:?}");
    // EXACTLY ONE finding. The `Corrupt` arm does NOT return
    // before recording the id as SEEN — `seen_ids.insert(claimed)`
    // precedes the digest comparison — so an indexed-and-corrupt
    // object produces one line, not a second `dropped` one. This
    // assertion is what would catch a later edit that reversed
    // that order.
    assert_eq!(
        out.lines().count(),
        1,
        "an INDEXED corrupt object is one finding, not also `dropped`: {out:?}"
    );
    // THE HEADLINE ASSERTION OF THE DIAGNOSTIC-ONLY DECISION, and
    // it is the exact inverse of what this test asserted before
    // verify became diagnostic-only. Reclaiming the object means
    // naming it by a path rebuilt after the walk; verify reports
    // it and leaves it alone. The cache reclaims it on its own
    // next read of it.
    assert!(
        path.exists(),
        "verify must REPORT a corrupt object and leave it on disk — it repairs nothing"
    );
    assert_eq!(
        fs::read(&path).unwrap_or_else(|e| panic!("{e}")),
        on_disk,
        "and it must not have been rewritten either — the corrupt bytes stay exactly as \
         they were, so a second run reports the same finding"
    );
}

/// The spec-named test, both directions in ONE run: an orphaned
/// file (present on disk, absent from the index) is `adopted`; an
/// index entry whose file is gone is `dropped`. Under the
/// diagnostic-only decision it additionally pins the two things
/// that make those reports HONEST — the index files are
/// byte-identical afterwards, and a SECOND run says exactly the
/// same thing. A clean second run would mean the first run repaired
/// the index, which a diagnostic-only verify never does.
#[test]
fn verify_reports_adopted_and_dropped_without_touching_the_index() {
    let dir = ScratchDir::new();
    let mut cache =
        Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}"));
    let (dropped_id, dropped_bytes) =
        (GrainId::of(b"will be dropped"), b"will be dropped".to_vec());
    cache.insert(&dropped_id, &dropped_bytes);
    cache.close().unwrap_or_else(|e| panic!("{e}"));

    // Simulate the single-object crash window's OPPOSITE case: the
    // index entry survives but the file is deleted out-of-band.
    let dhex = dropped_id.digest_hex();
    fs::remove_file(dir.0.join("objects").join(&dhex[..2]).join(&dhex))
        .unwrap_or_else(|e| panic!("{e}"));

    // Simulate the documented crash window itself: a file present,
    // absent from the index.
    let adopted_id = write_object(&dir.0, b"will be adopted");

    let snapshot_path = dir.0.join("index").join("snapshot");
    let journal_path = dir.0.join("index").join("journal");
    let snapshot_before = fs::read(&snapshot_path).unwrap_or_else(|e| panic!("{e}"));
    let journal_before = fs::read(&journal_path).unwrap_or_else(|e| panic!("{e}"));

    let (code, out, _err) = run_capture(&dir.0);
    assert_eq!(code, 1, "got {out:?}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "exactly two findings: {out:?}");
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("dropped\t") && l.contains(&dropped_id.to_string())),
        "missing dropped finding: {out:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("adopted\t") && l.contains(&adopted_id.to_string())),
        "missing adopted finding: {out:?}"
    );

    // NOTHING WAS WRITTEN. Byte-identity on both index files is
    // the mechanical form of "verify repairs nothing" — an
    // assertion a degenerate implementation that quietly rewrote
    // the snapshot could not pass.
    assert_eq!(
        fs::read(&snapshot_path).unwrap_or_else(|e| panic!("{e}")),
        snapshot_before,
        "verify must not rewrite index/snapshot"
    );
    assert_eq!(
        fs::read(&journal_path).unwrap_or_else(|e| panic!("{e}")),
        journal_before,
        "verify must not append to or truncate index/journal"
    );

    // And the findings REPEAT: there is no convergence, by design.
    // An operator re-running verify after reading its output must
    // see the same two lines, not a falsely clean run.
    let (code2, out2, _err2) = run_capture(&dir.0);
    assert_eq!(
        code2, 1,
        "the divergence persists until repair lands: {out2:?}"
    );
    let mut first: Vec<&str> = out.lines().collect();
    let mut second: Vec<&str> = out2.lines().collect();
    first.sort_unstable();
    second.sort_unstable();
    assert_eq!(
        first, second,
        "a second run must report exactly the same findings"
    );
}

/// Verify reports a healthy file left unlisted by an over-quota insert.
#[test]
fn verify_reports_an_unindexed_object_left_by_an_over_quota_insert() {
    let dir = ScratchDir::new();
    let mut cache = Cache::open(&dir.0, 1, &cache_origin()).unwrap();
    let bytes = b"over quota";
    let id = write_object(&dir.0, bytes);
    cache.insert(&id, bytes);
    cache.close().unwrap();

    let (code, out, _) = run_capture(&dir.0);
    assert_eq!(code, 1, "{out:?}");
    assert_eq!(out.lines().count(), 1, "{out:?}");
    assert!(
        out.starts_with("adopted\t") && out.contains(&id.to_string()),
        "{out:?}"
    );
}

/// A HEALTHY indexed object that transiently fails to open for a
/// reason other than `NotFound` (here: no read permission) must be
/// reported exactly ONCE, as `foreign` — never ALSO as `dropped`,
/// which would evict it from the index even though its bytes are
/// still sitting on disk, unread. Restoring readability and
/// re-verifying must find it still indexed (no `adopted`).
#[test]
fn a_transiently_unreadable_indexed_object_is_reported_once_and_never_evicted() {
    let dir = ScratchDir::new();
    let mut cache =
        Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}"));
    let (id, bytes) = (
        GrainId::of(b"healthy but locked out"),
        b"healthy but locked out".to_vec(),
    );
    cache.insert(&id, &bytes);
    cache.close().unwrap_or_else(|e| panic!("{e}"));

    let hex = id.digest_hex();
    let path = dir.0.join("objects").join(&hex[..2]).join(&hex);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap_or_else(|e| panic!("{e}"));

    let (code, out, _err) = run_capture(&dir.0);
    assert_eq!(code, 1, "got {out:?}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "a transiently-unreadable indexed object must produce exactly ONE finding, not \
         also a spurious dropped: {out:?}"
    );
    assert!(lines[0].starts_with("foreign\t"), "got {out:?}");

    // Restore permissions and re-verify: the index must still know
    // this object — no `adopted` line, proving it was never evicted.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap_or_else(|e| panic!("{e}"));
    let (code2, out2, _err2) = run_capture(&dir.0);
    assert_eq!(
        code2, 0,
        "the healthy object must never have been evicted from the index: {out2:?}"
    );
    assert!(!out2.contains("adopted"), "got {out2:?}");
}

/// Degenerate construction: a whole FANOUT directory exists but
/// cannot be enumerated (chmod 000). This must be REPORTED (never
/// silently skipped: that would drop it from the walk entirely) but
/// must NOT drive a `dropped` finding, and must NOT evict, the indexed
/// object that lives under it: the run never actually looked at that
/// part of the disk, so it has no evidence the object is gone.
#[test]
fn an_unreadable_fanout_dir_is_reported_but_never_falsely_drops_its_indexed_objects() {
    let dir = ScratchDir::new();
    let mut cache =
        Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}"));
    let (id, bytes) = (
        GrainId::of(b"trapped under an unreadable fanout"),
        b"trapped under an unreadable fanout".to_vec(),
    );
    cache.insert(&id, &bytes);
    cache.close().unwrap_or_else(|e| panic!("{e}"));

    let hex = id.digest_hex();
    let fanout_dir = dir.0.join("objects").join(&hex[..2]);
    fs::set_permissions(&fanout_dir, fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|e| panic!("{e}"));

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_capture(&dir.0)));
    // Restore permissions BEFORE asserting, so a failed assertion
    // still leaves the scratch dir cleanly removable.
    fs::set_permissions(&fanout_dir, fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("{e}"));
    let (code, out, _err) = result.unwrap_or_else(|e| std::panic::resume_unwind(e));

    assert_eq!(
        code, 1,
        "an unreadable fanout dir must be a reported finding, not silence: {out:?}"
    );
    assert!(
        !out.contains("dropped"),
        "an unreadable fanout dir must never drive a false dropped/eviction: {out:?}"
    );
    assert!(
        out.contains("foreign\t"),
        "the unreadable fanout dir itself must be reported: {out:?}"
    );

    // A second run (now readable) must find the object still
    // indexed — no `adopted`, proving nothing was evicted on the
    // evidence of a directory this run could not read.
    let (code2, out2, _err2) = run_capture(&dir.0);
    assert_eq!(
        code2, 0,
        "the object under the once-unreadable fanout must never have been evicted: {out2:?}"
    );
    assert!(!out2.contains("adopted"), "got {out2:?}");
}

/// [`scan_objects`] must report an entry its listing could not read,
/// both in `objects/` and in a fanout. Skipping one silently would let
/// `find_dropped` report `dropped` for an indexed id the run never
/// looked at. A directory stream that fails partway has no
/// deterministic, portable trigger (a directory that cannot be opened
/// has one: `an_unreadable_fanout_dir_...` above uses chmod), so this
/// gives the accumulator the outcome [`scan_objects`] records.
///
/// An unread entry of `objects/` has no name, so no `dir_hex`: its
/// `ScanOutcome::TopLevelUnreadable` must make `find_dropped` skip
/// EVERY indexed id this run, not just one prefix.
#[test]
fn a_top_level_unreadable_direntry_never_drives_a_false_dropped_eviction() {
    let indexed_id = GrainId::of(b"indexed but this run never actually saw the fanout list");
    let mut index_map = BTreeMap::new();
    index_map.insert(indexed_id, 64u32);

    let mut acc = AuditAccumulator::default();
    acc.handle_entry(
        ScanEntry {
            rel_path: b"objects/?".to_vec(),
            outcome: ScanOutcome::TopLevelUnreadable,
        },
        &index_map,
    );
    acc.find_dropped(Path::new("/unused"), &index_map);

    assert!(
        !acc.findings.iter().any(|f| f.kind == FindingKind::Dropped),
        "a top-level unreadable entry must never drive a dropped finding for an id this \
         run never looked for: {:?}",
        acc.findings
    );
    assert_eq!(
        acc.findings.len(),
        1,
        "the unreadable entry itself must still be reported: {:?}",
        acc.findings
    );
    assert_eq!(acc.findings[0].kind, FindingKind::Foreign);
    let _ = indexed_id;
}

/// An unread entry inside a fanout still has that fanout's `dir_hex`,
/// so [`scan_objects`] records `ScanOutcome::FanoutUnreadable`, as it
/// does for a fanout it cannot list at all. The doubt covers that one
/// prefix rather than the whole run.
#[test]
fn a_file_level_unreadable_direntry_scopes_the_false_dropped_guard_to_its_own_fanout() {
    let indexed_id = GrainId::of(b"indexed under the one fanout this run half-read");
    let hex = indexed_id.digest_hex();
    let mut index_map = BTreeMap::new();
    index_map.insert(indexed_id, 64u32);

    let mut acc = AuditAccumulator::default();
    let mut rel = b"objects/".to_vec();
    rel.extend_from_slice(&hex.as_bytes()[..2]);
    rel.push(b'/');
    rel.push(b'?');
    acc.handle_entry(
        ScanEntry {
            rel_path: rel,
            outcome: ScanOutcome::FanoutUnreadable {
                dir_hex: hex[..2].to_owned(),
            },
        },
        &index_map,
    );
    acc.find_dropped(Path::new("/unused"), &index_map);

    assert!(
        !acc.findings.iter().any(|f| f.kind == FindingKind::Dropped),
        "an id under an unreadable fanout must never be reported dropped: {:?}",
        acc.findings
    );
    assert!(!acc.top_level_unreadable);
}

/// The size a `Hashed` outcome carries is the length of the bytes
/// that were HASHED, not whatever an earlier `metadata` call saw.
/// A digest matching `claimed` pins the content and therefore its
/// length, so the two can only disagree when the file changed
/// between the stat and the read — exactly the case where trusting
/// the stat would record a size the verified bytes contradict.
#[test]
fn a_hashed_outcome_reports_the_length_of_the_bytes_it_actually_hashed() {
    let dir = ScratchDir::new();
    let body = b"the bytes that get hashed".to_vec();
    let id = write_object(&dir.0, &body);
    let path = crate::cache::object_path(&dir.0, &id);

    let mut err = Vec::new();
    match classify_path(&path, id, &mut err, b"objects/x") {
        ScanOutcome::Hashed {
            actual_digest,
            actual_size,
            ..
        } => {
            assert_eq!(actual_digest, id, "the planted bytes must verify");
            assert_eq!(
                actual_size,
                body.len() as u64,
                "the reported size must be the hashed buffer's length"
            );
        }
        other => panic!("a well-formed planted object must hash: {other:?}"),
    }
}

#[test]
fn a_recorded_size_that_disagrees_with_the_file_is_reported_and_not_corrected() {
    let dir = ScratchDir::new();
    let mut cache =
        Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}"));
    let (id, bytes) = (
        GrainId::of(b"size mismatch victim"),
        b"size mismatch victim".to_vec(),
    );
    cache.insert(&id, &bytes);
    cache.close().unwrap_or_else(|e| panic!("{e}"));

    // Forge the snapshot: same id, WRONG (understated) size.
    let snapshot_path = dir.0.join("index").join("snapshot");
    let forged = cacheindex::encode_snapshot(&[(id, 0)]).unwrap_or_else(|e| panic!("{e}"));
    fs::write(&snapshot_path, &forged).unwrap_or_else(|e| panic!("{e}"));
    let journal_path = dir.0.join("index").join("journal");
    fs::write(&journal_path, empty_journal_bytes()).unwrap_or_else(|e| panic!("{e}"));

    let (code, out, _err) = run_capture(&dir.0);
    assert_eq!(code, 1, "got {out:?}");
    assert!(out.starts_with("size-mismatch\t"), "got {out:?}");
    assert!(
        out.contains(&format!("\t0\t{}", bytes.len())),
        "got {out:?}"
    );

    // The forged snapshot is left EXACTLY as planted, and the
    // finding repeats. This test asserted the opposite before —
    // that the corrected size was durably written — and that
    // assertion was the reconciliation write, now removed.
    assert_eq!(
        fs::read(&snapshot_path).unwrap_or_else(|e| panic!("{e}")),
        forged,
        "verify must not correct the recorded size, only report it"
    );
    let (code2, out2, _err2) = run_capture(&dir.0);
    assert_eq!(
        code2, 1,
        "the mismatch persists until repair lands: {out2:?}"
    );
    assert!(out2.starts_with("size-mismatch\t"), "got {out2:?}");
}

#[test]
fn report_only_mode_never_mutates_and_reports_no_index_findings() {
    let dir = ScratchDir::new();
    let holder = Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}"));
    // holder keeps the writer lock ALIVE for the whole test.

    // An orphan AND a corrupt object both exist while the lock is held.
    let orphan = write_object(&dir.0, b"an orphan while locked");
    let corrupt_id = write_object(&dir.0, b"corrupt while locked");
    let chex = corrupt_id.digest_hex();
    let cpath = dir.0.join("objects").join(&chex[..2]).join(&chex);
    fs::write(&cpath, b"tampered").unwrap_or_else(|e| panic!("{e}"));

    let (code, out, err) = run_capture(&dir.0);
    assert_eq!(code, 1, "the corrupt object is still a finding: {out:?}");
    assert!(
        !out.contains("adopted"),
        "report-only must never report an index finding: {out:?}"
    );
    assert!(out.contains("corrupt\t"), "got {out:?}");
    assert!(
        err.contains("held by another process"),
        "must diagnose report-only mode on stderr: {err:?}"
    );
    // Never mutates: neither file was touched.
    let ohex = orphan.digest_hex();
    assert!(dir.0.join("objects").join(&ohex[..2]).join(&ohex).exists());
    assert!(
        cpath.exists(),
        "report-only must never delete, even a corrupt object"
    );

    drop(holder);
}

// ------------------------------------------------- multi-entry snapshots

/// TWO orphans, not one, and it is not redundant with the
/// single-orphan cases: `find_dropped` and the adopted path both
/// iterate `BTreeMap`s, and a bug that reported only the first
/// entry of a multi-entry set would pass every one-entry test in
/// this file. It also pins the no-convergence property at more
/// than one entry — this test asserted CONVERGENCE before, which
/// was the reconciliation write, now removed.
#[test]
fn two_orphans_are_both_reported_on_every_run() {
    let dir = ScratchDir::new();
    drop(Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}")));
    let first = write_object(&dir.0, b"orphan alpha");
    let second = write_object(&dir.0, b"orphan beta");

    let snapshot_path = dir.0.join("index").join("snapshot");
    let journal_path = dir.0.join("index").join("journal");
    let snapshot_before = fs::read(&snapshot_path).unwrap_or_else(|e| panic!("{e}"));
    let journal_before = fs::read(&journal_path).unwrap_or_else(|e| panic!("{e}"));

    let (code, out, _err) = run_capture(&dir.0);
    assert_eq!(code, 1, "got {out:?}");
    let adopted: Vec<&str> = out.lines().filter(|l| l.starts_with("adopted\t")).collect();
    assert_eq!(
        adopted.len(),
        2,
        "both orphans must be reported adopted, not just the first: {out:?}"
    );
    assert!(
        adopted.iter().any(|l| l.contains(&first.to_string()))
            && adopted.iter().any(|l| l.contains(&second.to_string())),
        "both ids must appear by name: {out:?}"
    );

    assert_eq!(
        fs::read(&snapshot_path).unwrap_or_else(|e| panic!("{e}")),
        snapshot_before,
        "adoption is REPORTED, never written"
    );
    assert_eq!(
        fs::read(&journal_path).unwrap_or_else(|e| panic!("{e}")),
        journal_before,
        "and no journal Insert is appended either"
    );

    let (code2, out2, _err2) = run_capture(&dir.0);
    assert_eq!(code2, 1, "the orphans are still orphans: {out2:?}");
    assert_eq!(
        out2.lines().filter(|l| l.starts_with("adopted\t")).count(),
        2,
        "a second run reports the same two, by design — nothing adopted them: {out2:?}"
    );
}

/// The hard-link disclosure primitive, closed IN ITS NO-RACE FORM
/// — the multiply-linked case, which is the one needing nothing
/// from the victim. The sole-link variant (link, then wait for the
/// original pathname to go) is NOT closed and is a register row;
/// this test does not claim otherwise. `link(2)` needs
/// search on the target's directory and write on the destination —
/// not read on the target, and not root — so an attacker who can
/// write into `objects/` links a file they CANNOT READ to a 64-hex
/// name of their choosing, and an operator's `gran verify` run
/// hashes it and prints the digest (a content-confirmation oracle)
/// or, past the size bound, its exact length.
///
/// It is fixed HERE rather than folded into the
/// descriptor-relative register row because that row's fix does not
/// close it: `openat(fanout_fd, name, O_NOFOLLOW)` opens a hard
/// link exactly as `open` does. Discharging the row would have
/// left this primitive live.
///
/// Mutation probe: drop the `nlink() > 1` arm and this test fails
/// with a `Hashed` outcome carrying the victim's digest.
#[test]
fn a_hard_linked_object_leaf_is_foreign_and_is_never_hashed() {
    let dir = ScratchDir::new();
    let secret = dir.0.join("a-file-the-attacker-cannot-read");
    let secret_bytes = b"the contents of somebody else's file".to_vec();
    fs::write(&secret, &secret_bytes).unwrap_or_else(|e| panic!("{e}"));
    let secret_digest = GrainId::of(&secret_bytes);

    // A 64-hex name the attacker CHOOSES — nothing constrains it to
    // relate to the linked file at all.
    let chosen = GrainId::of(b"any name at all");
    let hex = chosen.digest_hex();
    let fanout = dir.0.join("objects").join(&hex[..2]);
    fs::create_dir_all(&fanout).unwrap_or_else(|e| panic!("{e}"));
    let planted = fanout.join(&hex);
    fs::hard_link(&secret, &planted).unwrap_or_else(|e| panic!("hard_link: {e}"));

    let mut err = Vec::new();
    let outcome = classify_path(&planted, chosen, &mut err, b"objects/x");
    match outcome {
        ScanOutcome::Foreign { claimed } => assert_eq!(claimed, Some(chosen)),
        other => panic!(
            "a multiply-linked leaf must never be opened and hashed — it leaks the \
             digest of a file the attacker cannot read: {other:?}"
        ),
    }
    assert!(
        !format!("{outcome:?}").contains(&secret_digest.digest_hex()),
        "the victim's digest must not appear anywhere in the outcome"
    );

    // And a legitimate object — staged and renamed, so exactly one
    // link — must still hash normally. Without this the guard could
    // be satisfied by refusing everything.
    let honest = write_object(&dir.0, b"an ordinary object");
    let honest_path = crate::cache::object_path(&dir.0, &honest);
    assert!(
        matches!(
            classify_path(&honest_path, honest, &mut err, b"objects/y"),
            ScanOutcome::Hashed { .. }
        ),
        "a normal single-linked object must still be hashed"
    );
}

// ------------------------------------------- the whole-verb contract

/// **C13, and it is the test the others cannot substitute for.**
/// Every other case here drives ONE finding kind through the walk.
/// This drives all SIX in a single audit run and then asserts the
/// two properties that make the whole decision true at once: the
/// index files are byte-identical afterwards, and every object the
/// run complained about is still on disk.
///
/// The gap it closes, precisely: without this row, an
/// implementation that deleted oversized objects — the one kind no
/// end-to-end test covered — passed the entire suite.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the whole point is ONE run producing all six kinds — splitting the fixture \
              across helpers would let a kind stop firing while the test still passed, \
              which is the gap this test exists to close"
)]
fn a_run_producing_every_finding_kind_changes_nothing_on_disk() {
    let dir = ScratchDir::new();
    drop(Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}")));

    let healthy = write_object(&dir.0, b"healthy and correctly indexed");
    let corrupt = GrainId::of(b"claims to be this");
    let dropped = GrainId::of(b"indexed but its file is gone");
    let mismatch = write_object(&dir.0, b"indexed at the wrong size");
    let adopted = write_object(&dir.0, b"on disk, unknown to the index");

    // `corrupt`: a file AT its name whose bytes hash to something
    // else. Planted by hand, since `write_object` names by content.
    let chex = corrupt.digest_hex();
    fs::create_dir_all(dir.0.join("objects").join(&chex[..2])).unwrap_or_else(|e| panic!("{e}"));
    let corrupt_path = dir.0.join("objects").join(&chex[..2]).join(&chex);
    fs::write(&corrupt_path, b"but these are different bytes entirely")
        .unwrap_or_else(|e| panic!("{e}"));

    // `oversized`: past META_MAX_BYTES, so it is classified before
    // any hash is attempted. Its name is valid, which is what gets
    // it past `scan_objects`' admission checks.
    let over_id = GrainId::of(b"an object nobody will ever hash");
    let ohex = over_id.digest_hex();
    fs::create_dir_all(dir.0.join("objects").join(&ohex[..2])).unwrap_or_else(|e| panic!("{e}"));
    let over_path = dir.0.join("objects").join(&ohex[..2]).join(&ohex);
    let over_len = usize::try_from(META_MAX_BYTES + 1).unwrap_or_else(|e| panic!("{e}"));
    fs::write(&over_path, vec![0u8; over_len]).unwrap_or_else(|e| panic!("{e}"));

    // `foreign`: a name that is not a digest at all.
    let foreign_path = dir.0.join("objects").join(&chex[..2]).join("not-a-digest");
    fs::write(&foreign_path, b"whatever this is").unwrap_or_else(|e| panic!("{e}"));

    // Forge the index: healthy at its true size, mismatch at a
    // wrong one, dropped present with no file, corrupt indexed so
    // it is a corruption rather than an orphan.
    let mut entries: Vec<(GrainId, u32)> = vec![
        (
            healthy,
            u32::try_from(b"healthy and correctly indexed".len()).unwrap_or_else(|e| panic!("{e}")),
        ),
        (mismatch, 1), // deliberately wrong
        (dropped, 64),
        (corrupt, 38),
    ];
    entries.sort_unstable_by_key(|(id, _)| *id);
    let snapshot_path = dir.0.join("index").join("snapshot");
    let journal_path = dir.0.join("index").join("journal");
    fs::write(
        &snapshot_path,
        cacheindex::encode_snapshot(&entries).unwrap_or_else(|e| panic!("{e}")),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    fs::write(&journal_path, empty_journal_bytes()).unwrap_or_else(|e| panic!("{e}"));

    let snapshot_before = fs::read(&snapshot_path).unwrap_or_else(|e| panic!("{e}"));
    let journal_before = fs::read(&journal_path).unwrap_or_else(|e| panic!("{e}"));
    let corrupt_before = fs::read(&corrupt_path).unwrap_or_else(|e| panic!("{e}"));
    let over_len_before = fs::metadata(&over_path)
        .unwrap_or_else(|e| panic!("{e}"))
        .len();

    let (code, out, _err) = run_capture(&dir.0);
    assert_eq!(code, 1, "got {out:?}");

    for kind in [
        "corrupt\t",
        "dropped\t",
        "adopted\t",
        "foreign\t",
        "oversized\t",
        "size-mismatch\t",
    ] {
        assert!(
            out.lines().any(|l| l.starts_with(kind)),
            "every finding kind must appear in one run; missing {kind:?} in {out:?}"
        );
    }
    assert!(
        out.lines().any(|l| l.contains(&adopted.to_string())),
        "the adopted orphan must be named: {out:?}"
    );

    // NOTHING CHANGED. The index pair byte-for-byte, the corrupt
    // object byte-for-byte, and the oversized object still at its
    // full length — the one that had no end-to-end coverage at all.
    assert_eq!(
        fs::read(&snapshot_path).unwrap_or_else(|e| panic!("{e}")),
        snapshot_before,
        "index/snapshot must be byte-identical"
    );
    assert_eq!(
        fs::read(&journal_path).unwrap_or_else(|e| panic!("{e}")),
        journal_before,
        "index/journal must be byte-identical"
    );
    assert_eq!(
        fs::read(&corrupt_path).unwrap_or_else(|e| panic!("{e}")),
        corrupt_before,
        "a corrupt object is reported and LEFT, never unlinked or rewritten"
    );
    assert_eq!(
        fs::metadata(&over_path)
            .unwrap_or_else(|e| panic!("{e}"))
            .len(),
        over_len_before,
        "an OVERSIZED object is reported and LEFT — the kind no other test covers"
    );
    assert!(
        foreign_path.exists(),
        "a foreign file is reported, not removed"
    );
    for (what, id) in [
        ("adopted", adopted),
        ("size-mismatch", mismatch),
        ("healthy", healthy),
    ] {
        assert!(
            crate::cache::object_path(&dir.0, &id).exists(),
            "the {what} object must survive too — asserting only that CORRUPT and \
             OVERSIZED survive leaves every other path free to delete"
        );
    }

    // A SECOND RUN reports the same six kinds. That is what closes
    // what a single run leaves open: an
    // implementation that removed or rewrote the adopted or
    // mismatched object AFTER recording its first finding satisfies
    // every assertion above and diverges on the next run.
    let (code2, out2, _err2) = run_capture(&dir.0);
    assert_eq!(code2, 1, "the divergence persists: {out2:?}");
    let mut first: Vec<&str> = out.lines().collect();
    let mut second: Vec<&str> = out2.lines().collect();
    first.sort_unstable();
    second.sort_unstable();
    assert_eq!(
        first, second,
        "a second run must report exactly the same findings — no convergence, by design"
    );
}

// --------------------------------------------------- the standing gate

/// **The decision, mechanically enforced instead of asserted in
/// prose.** Every other test here checks a BEHAVIOUR at one input;
/// this checks the STRUCTURAL property the whole diagnostic-only
/// decision rests on — that nothing in this module's production
/// half can mutate the filesystem — and it is the form that
/// survives a later edit.
///
/// The failure mode this guards against is a defect class that
/// recurs, each fix closing only the instance last named. A
/// behavioural test proves one path does not
/// delete; only this proves no path does, including one added
/// later by someone unaware that verify must only report. If repair
/// legitimately returns using descriptor-relative filesystem operations, whoever
/// lands it will have to delete this test deliberately — which is
/// the point: it makes the decision visible at the moment it is
/// reversed, rather than letting it erode.
///
/// **What it does NOT prove, stated so a green run is not read as
/// more than it is.** It scans THIS module's source, so a mutation
/// routed through a helper in another module — some future
/// `cache::commit_whatever(root)` called from here — passes it
/// cleanly. The current call graph was traced and is clean, but a
/// trace is a fact about today and this is a tripwire for the
/// DIRECT form, which is the form all eight recurrences of this
/// defect actually took. Reading what the callees do is still a
/// human job.
#[test]
fn the_production_half_of_this_module_cannot_mutate_the_filesystem() {
    const SRC: &str = include_str!("../verify.rs");
    // Widened once: the first pass listed the nine obvious
    // mutators and missed five ways to write a file that do not
    // spell "write".
    // A SLICE, not a fixed-size array: the count is not a fact
    // worth maintaining, and getting it wrong is a compile error at
    // exactly the moment someone is trying to make the gate
    // stricter.
    const MUTATORS: &[&str] = &[
        "remove_file",
        "remove_dir",
        "::rename",
        "create_dir",
        "set_len",
        "set_permissions",
        "File::create",
        "File::options",
        "fs::write",
        "fs::copy",
        "fs::hard_link",
        "fs::soft_link",
        // `fs::symlink(` and NOT `symlink(`: the bare form matches
        // `is_symlink()`, which is a READ and is used by this
        // module's own refusal guards. The widened list caught that
        // on its first run — a detector that fires on the guards it
        // exists to protect is one somebody deletes.
        "fs::symlink(",
        "OpenOptions",
        // THE WRITE-CAPABLE `fsguard` HELPERS, and the sharpest
        // thing this list has to name: they were introduced in the
        // same commit that wrote this gate and imported into this
        // very module, so without them
        // `fsguard::open_regular_append(p)?.write_all(..)` in the
        // production half passes clean — the DIRECT form the gate
        // exists to catch, written through the crate's own helper.
        // `open_regular_read` is deliberately absent: reading is
        // what this verb does.
        "open_regular_append",
        "create_regular_lock",
    ];

    /// Comments say the words too ("performs no rename"), so the
    /// scan is over CODE only — a detector that trips on its own
    /// documentation would be turned off within a week.
    fn offenders(src: &str) -> Vec<String> {
        src.lines()
            .enumerate()
            .filter_map(|(i, line)| {
                let code = line.split("//").next().unwrap_or("");
                MUTATORS
                    .iter()
                    .find(|m| code.contains(**m))
                    .map(|m| format!("line {}: {m} in `{}`", i + 1, line.trim()))
            })
            .collect()
    }

    // POSITIVE CONTROL. A gate with no proof it can fire cannot
    // tell "clean" from "blind", and this project has now recorded
    // nine gates that failed open. If this assertion ever stops
    // holding, the scan below is meaningless and must not be read
    // as a pass.
    assert_eq!(
        offenders("    fs::remove_file(&path);").len(),
        1,
        "the detector itself is broken — it no longer recognises a mutating call, so its \
         verdict on the real source below means nothing"
    );
    assert!(
        offenders("//! performs no rename, no remove_file, no create_dir").is_empty(),
        "the detector must not trip on prose, or it will be disabled rather than obeyed"
    );
    // The write-capable helpers must be caught, and the read one
    // must NOT be — a gate that forbids reading would forbid the
    // verb.
    assert_eq!(
        offenders("    let f = fsguard::open_regular_append(&p)?;").len(),
        1,
        "the gate must catch the helpers this very change introduced"
    );
    assert!(
        offenders("    let f = fsguard::open_regular_read(&p)?;").is_empty(),
        "reading is the whole job; the gate must not forbid it"
    );
    // NEGATIVE control, and it is here because this exact false
    // positive happened: `is_symlink()` is a READ that the refusal
    // guards depend on, and a needle of `symlink(` flagged every
    // one of them. A gate that cries wolf on correct code gets
    // switched off, which is a slower way of having no gate.
    assert!(
        offenders("        Ok(m) if m.file_type().is_symlink() => Err(refuse()),").is_empty(),
        "reading whether something IS a symlink is not creating one"
    );
    assert!(
        offenders("    let meta = fs::symlink_metadata(&path).ok()?;").is_empty(),
        "lstat is a read, not a mutation"
    );

    // A needle of `"\nmod tests {"` alone, WITH the brace, behind
    // `.split(..).next().unwrap_or(SRC)` goes missing in a PARENT whose
    // tests are out of line (it ends with `mod tests;`), and the fallback
    // would silently widen the ceiling to the whole parent file.
    //
    // Why that is a FAIL-OPEN even though it looks harmless TODAY: the
    // parent is now entirely production, so a widened ceiling happens to
    // scan the right text. The guard does not rest on that. It rests on
    // the narrowing being CHECKED rather than incidentally correct — the
    // moment the parent regains any `#[cfg(test)]` text, a missing needle
    // silently puts it inside the scanned span and the verdict below
    // becomes a verdict about this suite's own fixtures.
    //
    // So: accept either spelling, and if NEITHER is found, fail loudly
    // rather than scan everything.
    let ceiling = SRC
        .find("\nmod tests {")
        .or_else(|| SRC.find("\nmod tests;"))
        .unwrap_or_else(|| {
            panic!(
                "this test's production/test ceiling marker is GONE from verify.rs ({} bytes \
                 read). It looks for `mod tests {{` (inline) or `mod tests;` (out-of-line). \
                 Without one, the scan below would cover this file's own test text \
                 and the mutation-scan's verdict would be about nothing. Re-point the needle; \
                 do NOT restore a fallback that widens the ceiling instead of failing",
                SRC.len()
            )
        });
    let production = SRC.get(..ceiling).unwrap_or("");
    assert!(
        production.contains("fn run_verify"),
        "sanity: the scanned span must actually be this module's production half"
    );
    let found = offenders(production);
    assert!(
        found.is_empty(),
        "gran verify is DIAGNOSTIC-ONLY: it must perform no \
         unlink, rename, truncation, directory creation or write under the root it is \
         given. Repair by RECONSTRUCTED path is the defect class this verb removed rather \
         than guarded for the eighth time; bringing one back needs the descriptor-relative \
         primitive anchored to held directory descriptors, not a new call here. Found:\n{}",
        found.join("\n")
    );
}

// ------------------------------------------- accumulator bookkeeping

/// C2, and it is exactly the kind of defect that appears when a
/// side effect is deleted without noticing what rode along with
/// it. The `seen_ids` insert for an oversized object has to be
/// explicit, or an INDEXED oversized object is reported `oversized`
/// by the walk and `dropped` again by `find_dropped` — two findings
/// for one file that is sitting right there.
///
/// Mutation probe: delete the `seen_ids.insert(claimed)` in the
/// `Oversized` arm and this test fails with two findings.
#[test]
fn an_indexed_oversized_object_is_reported_once_and_never_also_dropped() {
    let id = GrainId::of(b"indexed, and far too large");
    let mut index_map = BTreeMap::new();
    index_map.insert(id, 64u32);

    let hex = id.digest_hex();
    let mut rel = b"objects/".to_vec();
    rel.extend_from_slice(&hex.as_bytes()[..2]);
    rel.push(b'/');
    rel.extend_from_slice(hex.as_bytes());

    let mut acc = AuditAccumulator::default();
    acc.handle_entry(
        ScanEntry {
            rel_path: rel,
            outcome: ScanOutcome::Oversized {
                claimed: id,
                actual_size: META_MAX_BYTES + 1,
            },
        },
        &index_map,
    );
    acc.find_dropped(Path::new("/unused"), &index_map);

    assert_eq!(
        acc.findings.len(),
        1,
        "one file, one finding — the oversized object is ON DISK, so it is not also \
         dropped: {:?}",
        acc.findings
    );
    assert_eq!(acc.findings[0].kind, FindingKind::Oversized);
}

/// C6's top-level decision, tested where it can be: a FAILING
/// `DirEntry::file_type()` is not constructible portably (APFS and
/// ext4 answer from `readdir`'s `d_type` and never stat), so the
/// DECISION is what a test can pin and the call site is verified by
/// reading.
///
/// Mutation probe: return `Foreign { claimed: None }` for the
/// `Some` case and the first assertion fails — which is the whole
/// defect, because `find_dropped` would then conclude `dropped` for
/// every indexed id under a fanout this run never enumerated.
#[test]
fn an_undeterminable_top_level_entry_keeps_its_doubt_scoped_to_its_fanout() {
    assert!(
        matches!(
            unknown_type_top_level_outcome(Some("ab")),
            ScanOutcome::FanoutUnreadable { ref dir_hex } if dir_hex == "ab"
        ),
        "a valid two-hex name might BE that fanout, so the doubt must be scoped to it"
    );
    assert!(
        matches!(
            unknown_type_top_level_outcome(None),
            ScanOutcome::Foreign { claimed: None }
        ),
        "a non-fanout name can hold no indexed id, so plain foreign is honest"
    );
}

// ------------------------------------------------ hostile object leaves

/// C22, exercised where it can actually be exercised. A FIFO
/// planted at a valid object name is caught at ENUMERATION by
/// `DirEntry::file_type()` and never reaches `classify_object_file`
/// through the walk, so the walk cannot test the new flags. Called
/// DIRECTLY, it can: this is the state the walk reaches when the
/// leaf is replaced AFTER `file_type()` said "regular file", which
/// is not constructible as a race but is exactly one function call.
///
/// Behind a bounded join, because without `O_NONBLOCK` this open
/// never returns and the whole suite wedges rather than failing.
#[test]
fn classify_object_file_refuses_a_fifo_promptly_instead_of_blocking() {
    let dir = ScratchDir::new();
    let id = GrainId::of(b"whatever this name claims");
    let hex = id.digest_hex();
    let fanout = dir.0.join("objects").join(&hex[..2]);
    fs::create_dir_all(&fanout).unwrap_or_else(|e| panic!("{e}"));
    let path = fanout.join(&hex);
    crate::fsguard::testutil::mkfifo(&path);

    let outcome =
        crate::fsguard::testutil::within_deadline("classify_object_file on a FIFO", move || {
            let mut err = Vec::new();
            classify_path(&path, id, &mut err, b"objects/x")
        });
    match outcome {
        ScanOutcome::Foreign { claimed } => assert_eq!(
            claimed,
            Some(id),
            "a FIFO at a determinable object name must still count the id SEEN, or \
             find_dropped reports it dropped for a path that is occupied"
        ),
        other => panic!("a FIFO must be foreign, never opened or hashed: {other:?}"),
    }
}

/// The other half of C22: a SYMLINK at the leaf. Without
/// `O_NOFOLLOW` this open follows the link and verify hashes — and
/// PRINTS — a file from outside the root.
#[test]
fn classify_object_file_refuses_a_symlinked_leaf_instead_of_hashing_its_target() {
    let dir = ScratchDir::new();
    let victim = dir.0.join("victim-outside-the-objects-tree");
    fs::write(&victim, b"bytes that must never be hashed or printed")
        .unwrap_or_else(|e| panic!("{e}"));

    let id = GrainId::of(b"a name pointing somewhere else");
    let hex = id.digest_hex();
    let fanout = dir.0.join("objects").join(&hex[..2]);
    fs::create_dir_all(&fanout).unwrap_or_else(|e| panic!("{e}"));
    let path = fanout.join(&hex);
    std::os::unix::fs::symlink(&victim, &path).unwrap_or_else(|e| panic!("{e}"));

    let mut err = Vec::new();
    match classify_path(&path, id, &mut err, b"objects/x") {
        ScanOutcome::Foreign { claimed } => assert_eq!(claimed, Some(id)),
        other => {
            panic!("a symlinked leaf must be refused, never followed and hashed: {other:?}")
        }
    }
}

/// End to end, and its real job is proving the run TERMINATES: a
/// FIFO under `objects/` must not hang `gran verify` mid-walk. The
/// enumeration-time classification is asserted as it actually is —
/// `foreign`, plus `dropped` because a non-regular entry that
/// `file_type()` can SEE means the indexed object is genuinely not
/// there. Both statements are true and an operator needs both.
#[test]
fn a_fifo_under_objects_is_reported_and_the_run_terminates() {
    let dir = ScratchDir::new();
    let mut cache =
        Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}"));
    let (id, bytes) = (
        GrainId::of(b"replaced by a pipe"),
        b"replaced by a pipe".to_vec(),
    );
    cache.insert(&id, &bytes);
    cache.close().unwrap_or_else(|e| panic!("{e}"));

    let hex = id.digest_hex();
    let path = dir.0.join("objects").join(&hex[..2]).join(&hex);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap_or_else(|e| panic!("{e}"));
    fs::remove_file(&path).unwrap_or_else(|e| panic!("{e}"));
    crate::fsguard::testutil::mkfifo(&path);

    let root = dir.0.clone();
    let (code, out, _err) = crate::fsguard::testutil::within_deadline(
        "gran verify over a FIFO under objects/",
        move || run_capture(&root),
    );
    assert_eq!(code, 1, "got {out:?}");
    assert!(
        out.lines().any(|l| l.starts_with("foreign\t")),
        "the FIFO must be reported foreign: {out:?}"
    );
    assert!(
        out.lines().any(|l| l.starts_with("dropped\t")),
        "and the indexed object it replaced is genuinely gone, so dropped is also true: \
         {out:?}"
    );
    // Cleanup: a FIFO left behind can wedge the scratch-dir remove.
    let _ = fs::remove_file(&path);
}

// ------------------------------------------- symlink-refusal exhaustiveness

/// The exhaustive `fstatat` match in [`refuse_symlinked_objects_dir`]
/// must REFUSE on any unexpected error, not just on a symlink — a
/// fail-open `is_ok_and` rewrite would instead treat any error
/// (including this one) as "not a symlink" and let the walk
/// proceed. A name past `NAME_MAX` makes `fstatat` fail with a
/// non-`NotFound` error regardless of whether anything exists under the
/// anchored root, so no fixture needs to be created to exercise it.
#[test]
fn refuse_symlinked_objects_dir_refuses_on_a_non_notfound_lstat_error() {
    let dir = ScratchDir::new();
    let huge_component = "x".repeat(300);
    let result = refuse_symlinked_at(&anchored(&dir.0), OsStr::new(&huge_component));
    assert!(
        result.is_err(),
        "a non-NotFound fstatat error must be refused, never treated as \"not a symlink\": \
         {result:?}"
    );
}

// ------------------------------------- symlinked structural directories

/// An attacker plants `objects -> <victim dir>` in an otherwise
/// legitimate cache root (real marker, real lock, real `index/` —
/// only `objects/` is swapped for a symlink) plus a file inside the
/// victim directory that is well-formed BY NAME (64-hex under its
/// fanout) but whose content does not hash to that name.
///
/// This test was written when that content was DELETED through the
/// link, and it is kept now that nothing is deleted, because the
/// refusal is what stops the remaining harm: reading through the
/// link would let a planted directory choose which of an
/// operator's files verify hashes and prints. Refusal must be
/// cannot-open (exit 2), never a reported finding, and the
/// victim's file must be untouched and unmentioned.
#[test]
fn a_symlinked_objects_dir_is_refused_and_the_walk_cannot_reach_the_victim() {
    let dir = ScratchDir::new();
    drop(Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}")));

    let victim = ScratchDir::new();
    let claimed_hex = GrainId::of(b"the name this file claims").digest_hex();
    let fanout = &claimed_hex[..2];
    fs::create_dir_all(victim.0.join(fanout)).unwrap_or_else(|e| panic!("{e}"));
    let victim_file = victim.0.join(fanout).join(&claimed_hex);
    fs::write(
        &victim_file,
        b"different bytes; will not hash to the claimed name",
    )
    .unwrap_or_else(|e| panic!("{e}"));

    fs::remove_dir_all(dir.0.join("objects")).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&victim.0, dir.0.join("objects")).unwrap_or_else(|e| panic!("{e}"));

    let (code, _out, _err) = run_capture(&dir.0);
    assert!(
        victim_file.exists(),
        "a symlinked objects/ must never let gran verify delete the victim's file through it"
    );
    assert_eq!(
        code, 2,
        "a symlinked objects/ must be a refusal (cannot-open), never a finding"
    );
}

/// An attacker swaps `index/` for a symlink to a victim directory
/// holding its own files at the names verify reads (`snapshot`,
/// `journal`).
///
/// Written when those files were OVERWRITTEN through the link, and
/// kept now that nothing is written, because refusal still carries
/// weight: reading an index through a planted link would let the
/// attacker choose the set of ids verify compares against, and so
/// choose which of the operator's real objects get reported
/// `adopted` or `dropped`. Refusal must be cannot-open (exit 2),
/// never a reported finding, and the victim's files must be
/// byte-identical afterwards.
#[test]
fn a_symlinked_index_dir_is_refused_and_the_walk_cannot_read_the_victim() {
    let dir = ScratchDir::new();
    let mut cache =
        Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}"));
    let (id, bytes) = (
        GrainId::of(b"legit indexed object"),
        b"legit indexed object".to_vec(),
    );
    cache.insert(&id, &bytes);
    cache.close().unwrap_or_else(|e| panic!("{e}"));

    let victim = ScratchDir::new();
    let victim_snapshot = victim.0.join("snapshot");
    let victim_journal = victim.0.join("journal");
    fs::write(&victim_snapshot, b"victim snapshot must not be overwritten")
        .unwrap_or_else(|e| panic!("{e}"));
    fs::write(&victim_journal, b"victim journal must not be overwritten")
        .unwrap_or_else(|e| panic!("{e}"));

    // An orphan on disk (objects/ is untouched here — only index/ is
    // swapped) forces an ADOPTED finding, which is what drives the
    // full-snapshot rewrite path.
    write_object(&dir.0, b"an orphan forcing a snapshot rewrite");

    fs::remove_dir_all(dir.0.join("index")).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&victim.0, dir.0.join("index")).unwrap_or_else(|e| panic!("{e}"));

    let (code, _out, _err) = run_capture(&dir.0);

    assert_eq!(
        fs::read(&victim_snapshot).unwrap_or_else(|e| panic!("{e}")),
        b"victim snapshot must not be overwritten",
        "a symlinked index/ must never let gran verify overwrite the victim's snapshot"
    );
    assert_eq!(
        fs::read(&victim_journal).unwrap_or_else(|e| panic!("{e}")),
        b"victim journal must not be overwritten",
        "a symlinked index/ must never let gran verify overwrite the victim's journal"
    );
    assert_eq!(
        code, 2,
        "a symlinked index/ must be a refusal (cannot-open), never a finding"
    );
}

/// The independent guard, exercised directly: `scan_objects()` called
/// on its own, bypassing `Cache::open_for_verify()`/
/// `Store::open_for_verify()`'s open-time check entirely (no marker,
/// no lock — a bare directory with only a symlinked `objects/`),
/// must refuse rather than walk through it. Proves the guard does
/// not merely rely on running after the open-time check.
#[test]
fn scan_objects_refuses_a_symlinked_objects_dir_independently_of_the_open_time_check() {
    let dir = ScratchDir::new();
    let victim = ScratchDir::new();
    let id = GrainId::of(b"victim's own real object");
    let hex = id.digest_hex();
    fs::create_dir_all(victim.0.join(&hex[..2])).unwrap_or_else(|e| panic!("{e}"));
    fs::write(
        victim.0.join(&hex[..2]).join(&hex),
        b"victim's own real object",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&victim.0, dir.0.join("objects")).unwrap_or_else(|e| panic!("{e}"));

    let mut err = Vec::new();
    let result = scan_objects(&anchored(&dir.0), &mut err);
    match result {
        Err(_) => {}
        Ok(entries) => panic!(
            "scan_objects, called directly with no open-time check in front of it, must \
             refuse a symlinked objects/ on its own: got {} entries instead",
            entries.len()
        ),
    }
}

// ---------------------------------------------------- root-type detection

#[test]
fn a_store_marker_alone_selects_store_mode() {
    let dir = ScratchDir::new();
    crate::store::Store::open(&dir.0).unwrap_or_else(|e| panic!("{e}"));
    let mut err = Vec::new();
    assert!(matches!(
        detect_root_kind(&anchored(&dir.0), &mut err),
        Some(RootKind::Store)
    ));
}

#[test]
fn a_cache_marker_alone_selects_cache_mode() {
    let dir = ScratchDir::new();
    drop(Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}")));
    let mut err = Vec::new();
    assert!(matches!(
        detect_root_kind(&anchored(&dir.0), &mut err),
        Some(RootKind::Cache)
    ));
}

#[test]
fn both_markers_present_is_cannot_open() {
    let dir = ScratchDir::new();
    crate::store::Store::open(&dir.0).unwrap_or_else(|e| panic!("{e}"));
    // Plant a cache marker file directly (a fully-fledged Cache::open
    // in the SAME dir would collide with the store's own txn/lock
    // shapes in ways unrelated to this test) — root-type detection
    // only reads the marker's first line.
    fs::write(
        dir.0.join("granary-cache"),
        b"granary-cache-version 1\nchunker x\nhash blake3\norigin y z\n",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let mut err = Vec::new();
    assert!(detect_root_kind(&anchored(&dir.0), &mut err).is_none());
    assert!(err.iter().any(|_| true)); // some diagnostic was written
    let (code, _out, _err2) = run_capture(&dir.0);
    assert_eq!(code, 2);
}

#[test]
fn neither_marker_is_cannot_open() {
    let dir = ScratchDir::new();
    let (code, out, err) = run_capture(&dir.0);
    assert_eq!(code, 2);
    assert!(out.is_empty());
    assert!(!err.is_empty());
}

/// C7's negative, and the reason the boolean predicate had to
/// become a tri-state. Read as a boolean, an OVER-CAP cache marker
/// beside a valid store marker is `(true, false)` — "a store, no
/// cache" — and would silently run STORE-mode verification against a
/// directory whose type this process could not determine. The
/// honest answer is cannot-open. Note the existing
/// `is_store_marker_refuses_an_oversized_file` covers the
/// PREDICATE; nothing covered the DISPATCH, which is where the
/// conflation actually did harm.
#[test]
fn an_unreadable_cache_marker_beside_a_store_marker_is_cannot_open() {
    let dir = ScratchDir::new();
    crate::store::Store::open(&dir.0).unwrap_or_else(|e| panic!("{e}"));
    let mut oversized = b"granary-cache-version 1\n".to_vec();
    oversized.resize(128 * 1024, b'x');
    fs::write(dir.0.join("granary-cache"), &oversized).unwrap_or_else(|e| panic!("{e}"));

    let (code, out, err) = run_capture(&dir.0);
    assert_eq!(
        code, 2,
        "an unreadable marker of EITHER kind leaves the root's type undetermined: \
         out={out:?} err={err:?}"
    );
    assert!(
        err.contains("cache marker"),
        "the diagnostic must name WHICH marker could not be read: {err:?}"
    );
    assert!(out.is_empty(), "no findings may be reported: {out:?}");
}

/// The same conflation from the other side, and behind a bounded
/// join because a FIFO is the input that HANGS rather than fails
/// when the `O_NONBLOCK` half of the discipline regresses.
#[test]
fn a_fifo_cache_marker_is_cannot_open_and_does_not_hang() {
    let dir = ScratchDir::new();
    crate::store::Store::open(&dir.0).unwrap_or_else(|e| panic!("{e}"));
    let marker = dir.0.join("granary-cache");
    crate::fsguard::testutil::mkfifo(&marker);

    let root = dir.0.clone();
    let (code, _out, err) = crate::fsguard::testutil::within_deadline(
        "gran verify against a FIFO cache marker",
        move || run_capture(&root),
    );
    assert_eq!(code, 2, "got {err:?}");
    assert!(err.contains("cache marker"), "got {err:?}");
    let _ = fs::remove_file(&marker);
}

// ------------------------------------------------ index trustworthiness

/// C8/C16's headline negative: a cache whose snapshot cannot be
/// decoded and whose `objects/` is EMPTY must not verify clean —
/// exit 0, no output — which is what collapsing an untrustworthy
/// index to "an empty index" gives, since an empty index compared
/// against an empty tree finds nothing. The index file is itself
/// the finding.
#[test]
fn an_undecodable_snapshot_is_reported_never_reported_clean() {
    let dir = ScratchDir::new();
    drop(Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}")));
    fs::write(
        dir.0.join("index").join("snapshot"),
        b"not a snapshot at all",
    )
    .unwrap_or_else(|e| panic!("{e}"));

    let (code, out, err) = run_capture(&dir.0);
    assert_eq!(
        code, 1,
        "a damaged index is a finding, never a clean run: {out:?}"
    );
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        vec!["foreign\tindex/snapshot\t-\t-"],
        "exactly the index file, and nothing invented around it: {out:?}"
    );
    assert!(
        err.contains("cannot be trusted"),
        "the reason belongs on stderr, not in a machine-parsed column: {err:?}"
    );
}

/// And the comparison is SKIPPED rather than run against the
/// damage. Comparing a healthy object tree against an index that
/// decoded to "empty" would report every object `adopted` — a
/// flood of findings that describe the corruption rather than the
/// objects, burying the one line that is real.
#[test]
fn an_undecodable_snapshot_suppresses_the_index_comparison() {
    let dir = ScratchDir::new();
    let mut cache =
        Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}"));
    let (id, bytes) = (
        GrainId::of(b"a healthy object"),
        b"a healthy object".to_vec(),
    );
    cache.insert(&id, &bytes);
    cache.close().unwrap_or_else(|e| panic!("{e}"));
    fs::write(
        dir.0.join("index").join("snapshot"),
        b"not a snapshot at all",
    )
    .unwrap_or_else(|e| panic!("{e}"));

    let (code, out, _err) = run_capture(&dir.0);
    assert_eq!(code, 1, "got {out:?}");
    assert!(
        !out.contains("adopted"),
        "a healthy object must not be reported adopted just because the index is \
         unreadable — that describes the damage, not the object: {out:?}"
    );
    assert_eq!(out.lines().count(), 1, "exactly the index finding: {out:?}");
}

/// C16: the trust decision is PAIRWISE. An ABSENT snapshot beside a
/// PRESENT journal is `load_index`'s own tamper class, and a
/// snapshot-first decision (`Absent` -> trusted-empty) would audit
/// it as a clean empty cache.
#[test]
fn an_absent_snapshot_beside_a_present_journal_is_untrusted_not_empty() {
    let dir = ScratchDir::new();
    drop(Cache::open(&dir.0, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}")));
    fs::remove_file(dir.0.join("index").join("snapshot")).unwrap_or_else(|e| panic!("{e}"));

    let (code, out, err) = run_capture(&dir.0);
    assert_eq!(
        code, 1,
        "snapshot gone, journal present: incoherent, and never a clean run: {out:?} {err:?}"
    );
    assert!(
        out.contains("foreign\tindex/snapshot"),
        "the snapshot is the half that is missing, so it is the half reported: {out:?}"
    );
}

// ------------------------------------------------- the anchored root

#[test]
fn children_and_child_open_follow_the_held_folder_after_rename() {
    let scratch = ScratchDir::new();
    let original = scratch.0.join("original");
    let moved = scratch.0.join("moved");
    fs::create_dir_all(original.join("sub")).unwrap_or_else(|e| panic!("{e}"));
    fs::write(original.join("file"), b"123").unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink("sub", original.join("link")).unwrap_or_else(|e| panic!("{e}"));
    let root = VerifyRoot::open(&original).unwrap_or_else(|e| panic!("{e}"));
    fs::rename(&original, &moved).unwrap_or_else(|e| panic!("{e}"));
    fs::create_dir_all(original.join("replacement")).unwrap_or_else(|e| panic!("{e}"));

    for _ in 0..2 {
        let children = root.children(3).unwrap_or_else(|e| panic!("{e}"));
        assert!(!children.capped);
        let mut entries: BTreeMap<_, _> = children
            .entries
            .into_iter()
            .map(|entry| (entry.name, entry.metadata.unwrap_or_else(|e| panic!("{e}"))))
            .collect();
        assert_eq!(
            entries.remove(OsStr::new("sub")),
            Some(VerifyChildMetadata::Directory {
                identity: root
                    .open_child(OsStr::new("sub"))
                    .unwrap_or_else(|e| panic!("{e}"))
                    .identity()
                    .unwrap_or_else(|e| panic!("{e}"))
            })
        );
        assert_eq!(
            entries.remove(OsStr::new("file")),
            Some(VerifyChildMetadata::Regular { size: 3 })
        );
        assert_eq!(
            entries.remove(OsStr::new("link")),
            Some(VerifyChildMetadata::Symlink)
        );
        assert!(entries.is_empty());
    }

    let limited = root.children(1).unwrap_or_else(|e| panic!("{e}"));
    assert!(limited.capped);
    assert_eq!(limited.entries.len(), 1);
    let empty = root.children(0).unwrap_or_else(|e| panic!("{e}"));
    assert!(empty.capped);
    assert!(empty.entries.is_empty());
    assert!(root.open_child(OsStr::new("link")).is_err());
    for invalid in ["", ".", "..", "a/b", "/"] {
        assert_eq!(
            root.open_child(OsStr::new(invalid)).unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
            "{invalid:?}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn children_keep_native_non_utf8_names() {
    let scratch = ScratchDir::new();
    let name = OsStr::from_bytes(b"raw-\xff");
    fs::create_dir(scratch.0.join(name)).unwrap_or_else(|e| panic!("{e}"));
    let root = VerifyRoot::open(&scratch.0).unwrap_or_else(|e| panic!("{e}"));
    let children = root.children(1).unwrap_or_else(|e| panic!("{e}"));
    assert!(!children.capped);
    assert_eq!(
        children
            .entries
            .first()
            .unwrap_or_else(|| panic!("no entry"))
            .name,
        name
    );
    assert!(root.open_child(name).is_ok());
}

fn run_root_capture(root: &VerifyRoot) -> (u8, String, String) {
    capture(|out, err| run_verify_root(root, out, err))
}

/// #87's invariant, at the library: once a root is anchored, renaming a
/// DIFFERENT root into its path changes nothing about what is verified.
/// The replacement is a CACHE holding a corrupt object, so a run that
/// re-read any marker by path would classify the root as a cache, and a
/// run that re-resolved `objects/` would report the corrupt object. It
/// also holds a corrupt file under the SAME name as the selected store's
/// object, so a run that listed the anchor but opened a leaf by path
/// would hash the replacement's bytes and report them corrupt. The
/// anchored original is a clean store.
#[test]
fn an_anchored_root_replaced_by_rename_is_never_the_one_verified() {
    let parent = ScratchDir::new();
    let selected = parent.0.join("selected");
    let replacement = parent.0.join("replacement");
    drop(crate::store::Store::open(&selected).unwrap_or_else(|e| panic!("{e}")));
    let selected_hex = write_object(&selected, b"the selected store's clean object").digest_hex();
    Cache::open(&replacement, 1_000_000, &cache_origin())
        .unwrap_or_else(|e| panic!("{e}"))
        .close()
        .unwrap_or_else(|e| panic!("{e}"));
    let id = write_object(&replacement, b"the replacement's object");
    let hex = id.digest_hex();
    fs::write(
        replacement.join("objects").join(&hex[..2]).join(&hex),
        b"corrupted in the replacement",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let same_name = replacement.join("objects").join(&selected_hex[..2]);
    fs::create_dir_all(&same_name).unwrap_or_else(|e| panic!("{e}"));
    fs::write(
        same_name.join(&selected_hex),
        b"the replacement's bytes under the selected object's name",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let (control, control_out, _) = run_capture(&replacement);
    assert_ne!(
        (control, control_out.as_str()),
        (0, ""),
        "control: the replacement must not verify clean on its own"
    );

    let root = VerifyRoot::open(&selected).unwrap_or_else(|e| panic!("{e}"));
    fs::rename(&selected, parent.0.join("moved-away")).unwrap_or_else(|e| panic!("{e}"));
    fs::rename(&replacement, &selected).unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(
        root.kind(),
        Ok(Some(RootKind::Store)),
        "markers are read from the anchor"
    );
    let (code, out, err) = run_root_capture(&root);
    assert_eq!(
        (code, out.as_str()),
        (0, ""),
        "the anchored (clean) store must be the one verified, never the cache \
         renamed into its path: stderr {err:?}"
    );
    assert_eq!(
        err, "",
        "no object of the anchored store was skipped or reported as vanished"
    );
}

/// The cache form of the root replacement: the anchored cache's own lock
/// and index are the ones used. The replacement renamed into its path has
/// its writer lock HELD and an undecodable snapshot, so a lock or index
/// opened by path would report the lock busy or the index untrusted.
#[test]
fn an_anchored_cache_replaced_by_rename_uses_its_own_lock_and_index() {
    let parent = ScratchDir::new();
    let selected = parent.0.join("selected");
    let replacement = parent.0.join("replacement");
    let id = GrainId::of(b"the anchored cache's object");
    let mut anchored =
        Cache::open(&selected, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}"));
    anchored.insert(&id, b"the anchored cache's object");
    anchored.close().unwrap_or_else(|e| panic!("{e}"));
    // The insert must really have landed: a free-space guard that skipped
    // it would leave an empty cache, and the run below would pass vacuously.
    assert!(
        crate::cache::object_path(&selected, &id).is_file(),
        "the anchored cache's object must be on disk before the swap"
    );
    let anchored_root =
        crate::fsguard::at::anchor(&selected, false).unwrap_or_else(|e| panic!("{e}"));
    match Cache::open_for_verify(&anchored_root, &selected) {
        Ok(VerifyCache::WithIndex {
            index: VerifyIndex::Trusted(state),
            ..
        }) => assert!(
            state.entries.iter().any(|(entry, _)| *entry == id),
            "the anchored cache's index must record the object before the swap"
        ),
        other => panic!("the anchored cache must open with a trusted index: {other:?}"),
    }
    drop(anchored_root);
    let held =
        Cache::open(&replacement, 1_000_000, &cache_origin()).unwrap_or_else(|e| panic!("{e}"));
    fs::write(
        replacement.join("index").join("snapshot"),
        b"not a snapshot at all",
    )
    .unwrap_or_else(|e| panic!("{e}"));

    let root = VerifyRoot::open(&selected).unwrap_or_else(|e| panic!("{e}"));
    fs::rename(&selected, parent.0.join("moved-away")).unwrap_or_else(|e| panic!("{e}"));
    fs::rename(&replacement, &selected).unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(root.kind(), Ok(Some(RootKind::Cache)));
    let (_, _, control_err) = run_capture(&selected);
    assert!(
        control_err.contains("writer lock is held"),
        "control: a run by path reaches the replacement's held lock: {control_err:?}"
    );
    let (code, out, err) = run_root_capture(&root);
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (0, "", ""),
        "the anchored cache, with its free lock and trusted index, is the one verified"
    );
    drop(held);
}

/// Replacing `objects/` after its open cannot hide a corrupt object in
/// the directory the verifier pinned.
#[test]
fn verify_lists_the_pinned_objects_directory_after_replacement() {
    let store = ScratchDir::new();
    drop(crate::store::Store::open(&store.0).unwrap_or_else(|e| panic!("{e}")));
    let hex = write_object(&store.0, b"the pinned directory's object").digest_hex();
    let objects = store.0.join("objects");
    let object = objects.join(&hex[..2]).join(&hex);
    fs::write(&object, b"damaged").unwrap_or_else(|e| panic!("{e}"));

    let aside = store.0.join("objects-aside");
    AFTER_OBJECTS_OPEN.with_borrow_mut(|hook| {
        *hook = Some(Box::new(move || {
            fs::rename(&objects, &aside).unwrap_or_else(|e| panic!("{e}"));
            fs::create_dir(&objects).unwrap_or_else(|e| panic!("{e}"));
        }));
    });

    let (code, out, err) = run_capture(&store.0);
    assert!(store.0.join("objects-aside").is_dir(), "the swap must run");
    assert_eq!(code, 1, "stdout {out:?}, stderr {err:?}");
    assert!(
        out.starts_with(&format!("corrupt\tobjects/{}/{hex}\t", &hex[..2])),
        "{out:?}"
    );
}

/// The disclosure residual this module's header used to record: after
/// the top-level listing, `objects/<fanout>` is swapped for a symlink to
/// a directory outside the root. A walk that re-resolves the fanout by
/// path lists the victim directory and prints its names as `foreign`.
#[test]
fn a_fanout_swapped_for_a_symlink_after_listing_is_never_followed() {
    let dir = ScratchDir::new();
    drop(crate::store::Store::open(&dir.0).unwrap_or_else(|e| panic!("{e}")));
    let id = write_object(&dir.0, b"a clean object whose fanout is swapped");
    let fanout = id.digest_hex()[..2].to_owned();
    let victim = ScratchDir::new();
    fs::write(victim.0.join("victim-secret-name"), b"never listed")
        .unwrap_or_else(|e| panic!("{e}"));

    let fanout_path = dir.0.join("objects").join(&fanout);
    let aside = dir.0.join("fanout-aside");
    let target = victim.0.clone();
    AFTER_TOP_LEVEL_LISTING.with_borrow_mut(|hook| {
        *hook = Some(Box::new(move || {
            fs::rename(&fanout_path, &aside).unwrap_or_else(|e| panic!("{e}"));
            std::os::unix::fs::symlink(&target, &fanout_path).unwrap_or_else(|e| panic!("{e}"));
        }));
    });

    let (code, out, err) = run_capture(&dir.0);
    assert!(
        !out.contains("victim-secret-name") && !err.contains("victim-secret-name"),
        "a fanout swapped for a symlink must never be listed through: stdout {out:?} \
         stderr {err:?}"
    );
    assert_eq!(
        out,
        format!("foreign\tobjects/{fanout}\t-\t-\n"),
        "the swapped fanout is reported as one that could not be read safely"
    );
    assert_eq!(code, 1);
}

/// A root that is not a directory is cannot-open, and the refusal says
/// so with the OS error instead of naming a marker that was never read.
#[test]
fn a_root_that_is_not_a_directory_names_the_open_failure() {
    let dir = ScratchDir::new();
    let file = dir.0.join("a-file");
    fs::write(&file, b"not a root\n").unwrap_or_else(|e| panic!("{e}"));
    let (code, out, err) = run_capture(&file);
    assert_eq!(code, 2, "out={out:?} err={err:?}");
    assert!(out.is_empty(), "no findings may be reported: {out:?}");
    assert!(
        err.contains("cannot be opened as a directory") && !err.contains("marker"),
        "the refusal must name the open failure: {err:?}"
    );
}

/// Whether this process bypasses permission checks (root in a
/// container): a directory with no permissions at all is still listable.
fn bypasses_permissions() -> bool {
    let probe = ScratchDir::new();
    fs::set_permissions(&probe.0, fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|e| panic!("{e}"));
    let bypass = fs::read_dir(&probe.0).is_ok();
    fs::set_permissions(&probe.0, fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("{e}"));
    bypass
}

/// Run `gran verify` with `path` set to `mode`, restoring 0755 after.
fn run_with_mode(root: &Path, path: &Path, mode: u32) -> (u8, String, String) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap_or_else(|e| panic!("{e}"));
    let result = run_capture(root);
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
    result
}

/// Search-only directory opens let verify traverse a store root and
/// cache `index/` with mode 0311.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
#[test]
fn traversed_directories_need_no_read_permission() {
    let store = ScratchDir::new();
    drop(crate::store::Store::open(&store.0).unwrap_or_else(|e| panic!("{e}")));
    write_object(&store.0, b"a clean object under a search-only root");
    assert_eq!(
        run_with_mode(&store.0, &store.0, 0o311),
        (0, String::new(), String::new()),
        "a search-only store root"
    );

    let cache = ScratchDir::new();
    Cache::open(&cache.0, 1_000_000, &cache_origin())
        .unwrap_or_else(|e| panic!("{e}"))
        .close()
        .unwrap_or_else(|e| panic!("{e}"));
    let (code, out, err) = run_with_mode(&cache.0, &cache.0.join("index"), 0o311);
    assert_eq!(
        (code, out.as_str()),
        (0, ""),
        "a search-only index/ with readable files: stderr {err:?}"
    );
}

/// Directories verify lists need read permission: enumeration through
/// the pinned descriptor works for an empty `objects/` at mode 0400.
#[test]
fn a_read_only_empty_objects_dir_is_clean() {
    let store = ScratchDir::new();
    drop(crate::store::Store::open(&store.0).unwrap_or_else(|e| panic!("{e}")));
    let objects = store.0.join("objects");
    fs::create_dir_all(&objects).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        run_with_mode(&store.0, &objects, 0o400),
        (0, String::new(), String::new())
    );
}

/// A root with no permissions at all is cannot-open (exit 2, nothing on
/// stdout), as on the path-based walk.
#[test]
fn a_root_with_no_permissions_is_cannot_open() {
    if bypasses_permissions() {
        return;
    }
    let store = ScratchDir::new();
    drop(crate::store::Store::open(&store.0).unwrap_or_else(|e| panic!("{e}")));
    let (code, out, err) = run_with_mode(&store.0, &store.0, 0o000);
    assert_eq!((code, out.as_str()), (2, ""), "stderr {err:?}");
}

/// `VerifyRoot::open` refuses a symlink at the final component however
/// it is spelled: Linux follows `link/` even under `O_NOFOLLOW`.
#[test]
fn an_anchor_refuses_a_symlink_spelled_with_trailing_slashes() {
    let dir = ScratchDir::new();
    let store = dir.0.join("store");
    drop(crate::store::Store::open(&store).unwrap_or_else(|e| panic!("{e}")));
    let link = dir.0.join("link");
    std::os::unix::fs::symlink(&store, &link).unwrap_or_else(|e| panic!("{e}"));
    let mut spelled = link.as_os_str().to_owned();
    for _ in 0..2 {
        spelled.push("/");
        assert!(
            VerifyRoot::open(Path::new(&spelled)).is_err(),
            "{spelled:?} must be refused as a symlink"
        );
    }
    // A final `.` or `..` would resolve the link on the way to it.
    for tail in ["/.", "/..", "/./", "/../"] {
        let mut dotted = link.as_os_str().to_owned();
        dotted.push(tail);
        assert!(
            VerifyRoot::open(Path::new(&dotted)).is_err(),
            "{dotted:?} must be refused, never resolved through the link"
        );
    }
    let mut store_slash = store.as_os_str().to_owned();
    store_slash.push("/");
    assert!(
        VerifyRoot::open(Path::new(&store_slash)).is_ok(),
        "a real directory spelled with a trailing slash is still anchored"
    );
}

/// An empty path names no directory. The path-based walk joined marker
/// names onto it and so verified the current directory; the anchored walk
/// refuses it (exit 2, nothing on stdout). The binary-level test in
/// granary-cli's `harvest_integration` runs it inside a store, where the
/// path-based walk exited 0.
#[test]
fn an_empty_root_path_is_cannot_open() {
    let (code, out, _err) = run_capture(Path::new(""));
    assert_eq!((code, out.as_str()), (2, ""));
}

/// A fanout with read but no search permission is listed, and each
/// entry, which cannot be opened, is one `foreign` finding.
#[test]
fn a_read_only_fanout_reports_each_entry() {
    if bypasses_permissions() {
        return;
    }
    let store = ScratchDir::new();
    drop(crate::store::Store::open(&store.0).unwrap_or_else(|e| panic!("{e}")));
    let hex = write_object(&store.0, b"an object in a read-only fanout").digest_hex();
    let fanout = store.0.join("objects").join(&hex[..2]);
    let (code, out, err) = run_with_mode(&store.0, &fanout, 0o400);
    assert_eq!(
        (code, out),
        (1, format!("foreign\tobjects/{}/{hex}\t-\t-\n", &hex[..2])),
        "stderr {err:?}"
    );
}

/// A root whose own path fits `PATH_MAX` but whose marker path would not
/// is verified: every read is relative to the anchored root, so no path
/// longer than the root's reaches the kernel. Joining the marker name or
/// an object path onto the root would fail with `ENAMETOOLONG`.
#[test]
fn a_root_near_path_max_is_verified_through_its_anchor() {
    let scratch = ScratchDir::new();
    // Budget against the path the kernel resolves: Darwin spells the
    // temporary directory `/var/...` and resolves it to `/private/var/...`.
    let base = fs::canonicalize(&scratch.0).unwrap_or_else(|e| panic!("{e}"));
    let store = base.join("s");
    drop(crate::store::Store::open(&store).unwrap_or_else(|e| panic!("{e}")));
    // Populated, so the fanout and object opens run at depth too: a valid
    // object must verify, and a corrupt one must be read and reported.
    write_object(&store, b"a valid object at depth");
    let corrupt = write_object(&store, b"an object corrupted at depth").digest_hex();
    let corrupt_rel = format!("objects/{}/{corrupt}", &corrupt[..2]);
    fs::write(store.join(&corrupt_rel), b"not the hashed bytes").unwrap_or_else(|e| panic!("{e}"));
    let path_max = usize::try_from(libc::PATH_MAX).unwrap_or_else(|e| panic!("{e}"));
    // The root path is PATH_MAX - 2 bytes long (room for its NUL), so
    // `<root>/granary-store` exceeds PATH_MAX.
    let target = path_max - 2;
    let mut deep = base.clone();
    while deep.as_os_str().len() + 1 + 200 + 1 + 1 < target {
        deep.push("d".repeat(200));
        fs::create_dir(&deep).unwrap_or_else(|e| panic!("{e}"));
    }
    let last = target - deep.as_os_str().len() - 1;
    assert!((1..=255).contains(&last), "final component length {last}");
    let root = deep.join("r".repeat(last));
    assert_eq!(root.as_os_str().len(), target);
    assert!(root.as_os_str().len() + 1 + crate::store::MARKER_NAME.len() > path_max);
    fs::rename(&store, &root).unwrap_or_else(|e| panic!("{e}"));
    let (code, out, err) = run_capture(&root);
    assert_eq!(code, 1, "stdout {out:?} stderr {err:?}");
    let findings: Vec<&str> = out.lines().collect();
    assert_eq!(findings.len(), 1, "exactly the corrupt object: {out:?}");
    assert!(
        findings
            .first()
            .is_some_and(|line| line.starts_with("corrupt\t") && line.contains(&corrupt_rel)),
        "the corrupt object is read and reported, the valid one verifies: {out:?}"
    );
}

/// Only a fanout absent at its OPEN is a concurrent removal. A fanout that
/// was opened but whose listing failed — `NotFound` from setting up the
/// stream included — is unreadable, so its objects are never skipped
/// silently or concluded `dropped`.
#[test]
fn a_fanout_whose_listing_fails_after_open_is_unreadable_not_removed() {
    let not_found = || io::Error::from(io::ErrorKind::NotFound);
    let removed = open_and_list_fanout::<(), ()>(Err(not_found()), |()| Ok(()));
    assert!(matches!(removed, FanoutListing::Removed));
    let unopenable = open_and_list_fanout::<(), ()>(
        Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        |()| Ok(()),
    );
    assert!(matches!(unopenable, FanoutListing::Unreadable));
    let stream_gone = open_and_list_fanout::<(), ()>(Ok(()), |()| Err(not_found()));
    assert!(matches!(stream_gone, FanoutListing::Unreadable));
    let listed = open_and_list_fanout::<(), u8>(Ok(()), |()| Ok(7));
    assert!(matches!(listed, FanoutListing::Listed((), 7)));
}
