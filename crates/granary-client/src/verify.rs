// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! `gran verify`: walks a store or cache root and re-hashes every
//! object against its content address, reporting what it finds. See
//! `run_verify()` for the top-level dispatch; each mode's own function
//! states what it does and does not touch. Filenames and file CONTENTS
//! under a verify root are ATTACKER-INFLUENCED (this walks arbitrary
//! on-disk state), so every read here is bounded and every path byte is
//! treated as untrusted. An `objects/` tree that exists but cannot be
//! enumerated is a REFUSAL (cannot-open), never a silent empty/clean
//! result — see `scan_objects()`.
//!
//! **This verb REPORTS and REPAIRS NOTHING. It performs no unlink, no
//! rename, no truncation, no directory creation and no index write
//! under the root it is pointed at** — the only state it changes is an
//! advisory `flock` on a cache's `lock` file, held so the
//! snapshot/journal pair reads coherently against a concurrent
//! compaction. That is a deliberate design constraint, not an
//! omission. Every repair verb wants to name its target by
//! RECONSTRUCTING a path (`root/objects/<fanout>/<hex>`) long after
//! the one-time check that the intervening directories were real
//! directories, and whoever can write into the root during the walk —
//! measured at roughly 1.7s for 20k objects — can swap a component for
//! a symlink in between and steer the repair outside the root. Repair
//! returns when the operations it needs are descriptor-relative
//! (anchor the root once, descend with `openat` +
//! `O_NOFOLLOW|O_DIRECTORY`, act relative to the pinned directory), so
//! that no intermediate component is ever re-resolved by name.
//!
//! **The READ path is now that shape.** A run anchors its root ONCE
//! ([`VerifyRoot`]) and makes every read relative to a held directory
//! descriptor, one component at a time, never following a symlink: the
//! markers, the cache's `lock`, `index/` and its two files, `objects/`,
//! each fanout (opened from the held `objects/` descriptor and listed
//! through its own) and each object (opened from its held fanout). So
//! the two path-resolution residuals this header used to record are
//! closed for reads. A root renamed away after anchoring is still the
//! one verified and one renamed INTO its path is never read; and an
//! `objects/<fanout>` swapped for a symlink after the listing fails its
//! no-follow directory open (`ENOTDIR` on Linux and macOS). Verify reports
//! an unreadable fanout and never lists the link's target. The root
//! anchoring is still path-based. `gran verify <path>` resolves `<path>`
//! once and follows a final symlink to its directory target.
//!
//! The HARD-LINK case is tracked separately and is only PARTLY closed.
//! A leaf with more than one link is refused outright (see
//! `classify_object_file`), which kills the no-race form; but an
//! attacker who links a victim in and then waits for the ORIGINAL
//! pathname to disappear leaves the planted leaf at one link, and
//! nothing at this layer tells that apart from an object this project
//! created. The negative was confirmed directly: no metadata field
//! decides it — `st_dev` matches for EVERY hard link by
//! definition, and mode, uid, birthtime and inode describe present
//! state rather than creation history. Closing it needs trusted
//! creation-time provenance or prevention, not another `fstat`
//! predicate. Register row: trusted creation-time provenance for objects.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use granary_core::hash::{DIGEST_LEN, GrainId, HashAlgorithm};
use granary_store::bounds::META_MAX_BYTES;

use crate::cache::{self, Cache, VerifyCache, VerifyIndex, decode_hex_digest, is_lower_hex};
use crate::fsguard::{self, MarkerProbe};
use crate::store::{self};

/// One finding kind, SIX in total: `corrupt` (hash mismatch), `dropped`
/// (an index entry whose file is gone — cache only), `adopted` (a file
/// the index does not know — cache only), `foreign` (name/fanout/
/// regular-file violation, a validated entry that failed to open, stat
/// or read, a fanout directory that could not be enumerated at all,
/// or an INDEX FILE that exists and cannot be trusted — cache only for
/// that last case), `oversized` (exceeds `META_MAX_BYTES`),
/// `size-mismatch` (an indexed, correctly-hashed object whose RECORDED
/// size differs from its actual size — cache only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FindingKind {
    Corrupt,
    Dropped,
    Adopted,
    Foreign,
    Oversized,
    SizeMismatch,
}

impl FindingKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Corrupt => "corrupt",
            Self::Dropped => "dropped",
            Self::Adopted => "adopted",
            Self::Foreign => "foreign",
            Self::Oversized => "oversized",
            Self::SizeMismatch => "size-mismatch",
        }
    }
}

/// One `gran verify` finding, pre-encoding. `path` is ROOT-RELATIVE RAW
/// BYTES (a Unix path is arbitrary bytes) — percent-encoded only
/// at output time ([`encode_finding_line`]), never earlier, so no
/// information is lost before it must be.
#[derive(Debug)]
struct Finding {
    kind: FindingKind,
    path: Vec<u8>,
    expected: String,
    actual: String,
}

fn finding(
    kind: FindingKind,
    path: Vec<u8>,
    expected: impl Into<String>,
    actual: impl Into<String>,
) -> Finding {
    Finding {
        kind,
        path,
        expected: expected.into(),
        actual: actual.into(),
    }
}

/// every byte outside `[A-Za-z0-9._/-]` becomes `%XX` uppercase
/// hex — deterministic, injection-proof (a TAB or NEWLINE in an
/// attacker-controlled filename can never inject a field or a whole
/// line into this machine-parsed format), reversible.
fn percent_encode_path(path: &[u8]) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// `<kind>\t<encoded-relpath>\t<expected>\t<actual>` — one line, no
/// trailing newline (the caller's `writeln!` supplies it).
fn encode_finding_line(f: &Finding) -> String {
    format!(
        "{}\t{}\t{}\t{}",
        f.kind.as_str(),
        percent_encode_path(&f.path),
        f.expected,
        f.actual
    )
}

// --------------------------------------------------------------- the walk

/// One classified `objects/` entry from the raw scan — BEFORE any index
/// cross-reference, which only a cache root's index audit performs.
#[derive(Debug)]
enum ScanOutcome {
    /// Name/fanout/regular-file violation, OR a validated name (64-hex,
    /// correct fanout, regular per the listing's kind) that failed
    /// to open/stat/read for a reason other than `NotFound`. `claimed`
    /// carries the id in the second case (the name IS a real,
    /// determinable grain id — just transiently unreadable) and is
    /// `None` in the first (no id can be derived from a malformed
    /// name at all). A cross-referencing caller MUST still count a
    /// `Some` id as "seen on disk": the file is there, only unread,
    /// so it must never ALSO be reported `dropped` and evicted for the
    /// same reason it could not be opened.
    Foreign { claimed: Option<GrainId> },
    /// Vanished between enumeration and open — a concurrent
    /// eviction under a live writer verify does not hold the lock
    /// against, never a finding.
    Vanished,
    /// The fanout directory itself could not be enumerated (a
    /// non-`NotFound` error opening it) — as opposed to one that
    /// vanished between the top-level listing and this open, which is
    /// a concurrent removal and never reported. Any object that would
    /// have lived under this fanout could still be sitting on disk,
    /// unseen this run; a cross-referencing caller must not conclude
    /// `dropped` for indexed ids under this prefix on that evidence.
    FanoutUnreadable { dir_hex: String },
    /// An entry at the TOP level of `objects/` (the fanout listing
    /// itself) came back an `Err` from the directory stream — before
    /// even a name could be read, so there is no `dir_hex` to scope the
    /// doubt to the way [`Self::FanoutUnreadable`] does. Any fanout
    /// could be the one this entry would have named; a
    /// cross-referencing caller must not conclude `dropped` for ANY
    /// indexed id this run on that evidence.
    TopLevelUnreadable,
    /// Opened; its size (via the OPEN DESCRIPTOR's own metadata, never
    /// the listing's, so the size checked and the
    /// bytes hashed always come from the same open) exceeds
    /// [`META_MAX_BYTES`].
    Oversized { claimed: GrainId, actual_size: u64 },
    /// Hashed successfully: the id its NAME claims, and the id its
    /// BYTES actually hash to.
    Hashed {
        claimed: GrainId,
        actual_digest: GrainId,
        actual_size: u64,
    },
}

struct ScanEntry {
    rel_path: Vec<u8>,
    outcome: ScanOutcome,
}

/// Fail-closed guard for the walk's OWN structural-directory safety,
/// independent of whatever the root's open-time check already
/// confirmed, so that a symlinked `objects/` is refused with its own
/// diagnostic rather than reaching the walk at all — a guard that only
/// ever runs once, elsewhere, is not a guard. The walk's own
/// non-following open of `objects/` is the backstop for a link swapped
/// in after this check. Exhaustive on the `fstatat` result and FAIL
/// CLOSED on the unexpected arm: `is_ok_and` would treat a transient
/// error (`EIO`, `EACCES`) as "not a symlink".
fn refuse_symlinked_objects_dir(root: &VerifyRoot) -> Result<(), String> {
    refuse_symlinked_at(root, OsStr::new("objects"))
}

/// [`refuse_symlinked_objects_dir`]'s check of one `name` directly under
/// the anchored root: a non-following `fstatat` relative to the held
/// descriptor, never a path resolved again.
fn refuse_symlinked_at(root: &VerifyRoot, name: &OsStr) -> Result<(), String> {
    let path = root.display.join(name);
    match fsguard::at::is_symlink(&root.dir, name) {
        Ok(true) => Err(format!(
            "{} is a symlink; gran verify refuses to walk through a symlinked structural \
             directory",
            path.display()
        )),
        Ok(false) => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Enumerate EVERY entry under `<root>/objects/` and classify it — no
/// admit-or-drop wrapper; every entry gets an outcome, `Foreign`
/// included, never silence. Bounded, buffered reads throughout: a file
/// is opened once and its size AND content both come from that same
/// descriptor, never a second path-based stat that a TOCTOU could see
/// something different through. Refuses (rather than walks) a symlinked
/// `objects/` before touching it at all — see
/// [`refuse_symlinked_objects_dir`]. An `objects/` that is absent is a
/// legitimately empty tree (`NotFound`, exit 0 if nothing else is
/// found); one that exists but cannot be enumerated for any OTHER
/// reason is a REFUSAL (propagated as `Err`, cannot-open, exit 2) —
/// this walk never reports a tree clean that it could not read.
#[expect(
    clippy::too_many_lines,
    reason = "one two-level walk (fanout dirs, then their files) with every \
              exit classified inline — splitting the classification out \
              would scatter the exhaustive outcome list this function's \
              own doc promises across helpers"
)]
fn scan_objects(root: &VerifyRoot, err: &mut impl Write) -> Result<Vec<ScanEntry>, String> {
    refuse_symlinked_objects_dir(root)?;
    let objects_display = root.display.join("objects");
    let mut out = Vec::new();
    // The no-follow directory open also refuses a symlink swapped in
    // after the check above. On Linux and macOS it reports `ENOTDIR`,
    // which the caller treats as a cannot-open error.
    let objects = match fsguard::at::directory(&root.dir, OsStr::new("objects")) {
        Ok(objects) => objects,
        // Absent objects/: a legitimately empty store/cache, nothing to
        // scan.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        // Anything else (a regular file where a directory belongs,
        // EACCES, a symlink, ...) is a REFUSAL, never a silent empty
        // result: verify must not report a tree clean that it could not
        // even read.
        Err(e) => return Err(format!("{}: {e}", objects_display.display())),
    };
    #[cfg(test)]
    after_objects_open();
    #[expect(
        unsafe_code,
        reason = "the objects listing uses a handle opened locally and kept unaliased throughout enumeration"
    )]
    // SAFETY: objects was opened here and has never been cloned or shared.
    let top = unsafe { fsguard::at::list(&objects) }
        .map_err(|e| format!("{}: {e}", objects_display.display()))?;
    #[cfg(test)]
    after_top_level_listing();
    for dir_entry in top {
        let Ok((dir_name, dir_kind)) = dir_entry else {
            // The directory stream itself failed to produce this entry
            // (a transient I/O error reading it) — no name was ever
            // read, so there is no `dir_hex` to record. Reported, never
            // silently skipped: silence here is exactly what let
            // `find_dropped()` conclude `dropped` for an indexed id
            // whose fanout this entry might have named.
            out.push(ScanEntry {
                rel_path: b"objects/?".to_vec(),
                outcome: ScanOutcome::TopLevelUnreadable,
            });
            continue;
        };
        let dir_hex = dir_name.to_str().filter(|s| is_lower_hex(s, 2));
        let mut dir_rel = b"objects/".to_vec();
        dir_rel.extend_from_slice(dir_name.as_bytes());
        let Ok(dir_kind) = dir_kind else {
            out.push(ScanEntry {
                rel_path: dir_rel,
                outcome: unknown_type_top_level_outcome(dir_hex),
            });
            continue;
        };
        let Some(dir_hex) = dir_hex.filter(|_| dir_kind == fsguard::at::EntryKind::Directory)
        else {
            out.push(ScanEntry {
                rel_path: dir_rel,
                outcome: ScanOutcome::Foreign { claimed: None },
            });
            continue;
        };
        // The fanout is opened relative to the held objects/ descriptor.
        // That open refuses symlinks. The listing and object reads then
        // use the pinned fanout.
        #[expect(
            unsafe_code,
            reason = "the fanout listing receives its newly opened handle before it can be shared"
        )]
        let listed = open_and_list_fanout(
            fsguard::at::directory(&objects, &dir_name),
            // SAFETY: open_and_list_fanout passes the just-opened handle
            // directly to this closure without cloning or sharing it.
            |fanout| unsafe { fsguard::at::list(fanout) },
        );
        let (fanout, sub) = match listed {
            FanoutListing::Listed(fanout, sub) => (fanout, sub),
            // The fanout dir vanished between the top-level listing and
            // this open: a concurrent removal, not a finding — mirrors
            // `classify_object_file()`'s own `NotFound` arm for a single
            // object.
            FanoutListing::Removed => continue,
            // Something EXISTS there that could not be enumerated safely
            // (see `open_and_list_fanout`): its objects may be on disk,
            // unseen. Reported as its own outcome — never `Foreign` with a
            // derived id, never left to `find_dropped()` to call them
            // `dropped`.
            FanoutListing::Unreadable => {
                out.push(ScanEntry {
                    rel_path: dir_rel,
                    outcome: ScanOutcome::FanoutUnreadable {
                        dir_hex: dir_hex.to_owned(),
                    },
                });
                continue;
            }
        };
        for file_entry in sub {
            let Ok((file_name, file_kind)) = file_entry else {
                // The directory stream failed to produce this ONE entry
                // inside an otherwise-enumerable fanout dir — the name
                // was never read, so there is no way to know which id
                // (if any) it would have named. Treated the same as the
                // whole fanout being unreadable
                // (`ScanOutcome::FanoutUnreadable`): reported, and the
                // prefix is marked so `find_dropped()` cannot conclude
                // `dropped` for an indexed id that might be exactly
                // this unread entry.
                let mut rel = dir_rel.clone();
                rel.extend_from_slice(b"/?");
                out.push(ScanEntry {
                    rel_path: rel,
                    outcome: ScanOutcome::FanoutUnreadable {
                        dir_hex: dir_hex.to_owned(),
                    },
                });
                continue;
            };
            let mut rel = dir_rel.clone();
            rel.push(b'/');
            rel.extend_from_slice(file_name.as_bytes());

            // The NAME is decoded BEFORE the entry's kind is consulted,
            // and the order matters: a kind that could not be determined
            // must still be able to say WHICH id it could not classify.
            // Reported with no id, `find_dropped()` concludes `dropped`
            // for an object that is sitting right there — the same
            // false-report class the stream-error arms already close;
            // an undetermined kind needs that protection too.
            let claimed = file_name
                .to_str()
                .filter(|s| is_lower_hex(s, DIGEST_LEN * 2))
                .filter(|h| h.get(..2) == Some(dir_hex))
                .and_then(decode_hex_digest)
                .map(|digest| GrainId::from_parts(HashAlgorithm::Blake3, digest));

            let Ok(file_kind) = file_kind else {
                out.push(ScanEntry {
                    rel_path: rel,
                    // `claimed` and not `None`: see above. No helper —
                    // the decision here IS `Foreign { claimed }`, and a
                    // pure function that returns its own argument
                    // cannot be given a test that fails.
                    outcome: ScanOutcome::Foreign { claimed },
                });
                continue;
            };
            // A bad name, a fanout mismatch, or a non-regular entry: no
            // id may be attributed to it, so `claimed` is dropped here
            // deliberately rather than carried into the finding.
            //
            // **This is ASYMMETRIC with the open-time refusals below,
            // and the asymmetry is the intended answer rather than an
            // oversight.** A symlink or FIFO that the listing can SEE at
            // this name means the object is definitively not there:
            // `foreign` here plus `dropped` from `find_dropped()` is two
            // true statements about one id, and an operator needs both
            // (the path is occupied AND the object is missing). A
            // symlink or FIFO that appears only between the listing and
            // `classify_object_file`'s open is a different state of
            // knowledge — a regular file with the right name was there a
            // moment ago — so that path stays conservative and reports
            // `foreign` alone, never inventing a `dropped` for an object
            // it last saw present.
            let Some(claimed) = claimed.filter(|_| file_kind == fsguard::at::EntryKind::Regular)
            else {
                out.push(ScanEntry {
                    rel_path: rel,
                    outcome: ScanOutcome::Foreign { claimed: None },
                });
                continue;
            };
            let outcome = classify_object_file(&fanout, &file_name, claimed, err, &rel);
            if matches!(outcome, ScanOutcome::Vanished) {
                continue; // a concurrent eviction, never a finding
            }
            out.push(ScanEntry {
                rel_path: rel,
                outcome,
            });
        }
    }
    Ok(out)
}

/// What opening and listing one fanout directory found.
enum FanoutListing<F, E> {
    /// Opened and listed: the held descriptor and its entries.
    Listed(F, E),
    /// Absent when opened: removed concurrently since the top-level
    /// listing.
    Removed,
    /// Present but not enumerable.
    Unreadable,
}

/// Classify one fanout's open and its listing. Only a `NotFound` from
/// the OPEN is a concurrent removal. Once the directory is held, any
/// failure to list it — `NotFound` from setting up the stream included —
/// means it exists and was not read, so it is unreadable, never skipped.
fn open_and_list_fanout<F, E>(
    opened: io::Result<F>,
    list: impl FnOnce(&F) -> io::Result<E>,
) -> FanoutListing<F, E> {
    match opened {
        Err(e) if e.kind() == io::ErrorKind::NotFound => FanoutListing::Removed,
        Err(_) => FanoutListing::Unreadable,
        Ok(fanout) => match list(&fanout) {
            Ok(entries) => FanoutListing::Listed(fanout, entries),
            Err(_) => FanoutListing::Unreadable,
        },
    }
}

/// What a TOP-LEVEL `objects/` entry becomes when its kind cannot be
/// determined (the directory stream gave no type and the non-following
/// `fstatat` fallback failed) — the kind could not be
/// determined, so the entry was never enumerated as a fanout dir.
///
/// A valid two-hex NAME is the whole question. If this entry might
/// have been the fanout `<hex>/`, then every indexed id under that
/// prefix is one this run did NOT look at, and concluding `dropped`
/// for them on that evidence is a false finding —
/// [`ScanOutcome::FanoutUnreadable`] is the outcome that already
/// scopes exactly this doubt, and it still emits its own `foreign`
/// line, so nothing is hidden. A name that is not two hex digits can
/// hold no indexed id at all, so plain `Foreign` is honest there.
///
/// Split out as a pure function because a FAILING kind lookup is not
/// constructible portably — on APFS and ext4 the kind comes from
/// `readdir`'s `d_type` and never stats — so
/// the DECISION is what a test can pin; the call site is verified by
/// reading.
fn unknown_type_top_level_outcome(dir_hex: Option<&str>) -> ScanOutcome {
    match dir_hex {
        Some(hex) => ScanOutcome::FanoutUnreadable {
            dir_hex: hex.to_owned(),
        },
        None => ScanOutcome::Foreign { claimed: None },
    }
}

/// Open, size-check and hash ONE already-validated candidate: the
/// caller has already confirmed the name is 64-hex, matches its fanout
/// dir, and the entry is a regular file (per the listing's own,
/// non-following kind) — this function's only job is the open+hash
/// step, and its `NotFound` arm is what makes the case of a live writer
/// unlinking an object between enumeration and open safe: a vanished
/// file is [`ScanOutcome::Vanished`], never `Foreign`, so a healthy
/// cache racing a concurrent eviction is never misreported as corrupt.
/// A single open descriptor serves BOTH the size check and the content
/// read, so the other half of the race (replaced after open) cannot
/// mislead either: the bytes hashed are exactly the bytes whose size
/// was just checked. Every `Foreign` this function returns carries
/// `claimed: Some(claimed)` — the caller already proved the name is a
/// real, determinable grain id before calling in, so a transient open/
/// stat/read failure here (`EACCES`, `EMFILE`, `EISDIR`, ...) must
/// still count as "this id was seen on disk" for any index
/// cross-reference, never ALSO reported `dropped` and evicted for the
/// very object it just failed to open.
fn classify_object_file(
    fanout: &fs::File,
    name: &OsStr,
    claimed: GrainId,
    err: &mut impl Write,
    rel_for_log: &[u8],
) -> ScanOutcome {
    // `fsguard`, not a bare `File::open`. The listing's kind was honest
    // when it was read, but this is a FRESH open of the leaf name
    // (relative to the held fanout descriptor): between the two, whoever can
    // write into `objects/<fanout>/` can swap the leaf for a SYMLINK
    // (a plain open follows it and verify would hash and report bytes
    // from outside the root) or for a FIFO (a plain `O_RDONLY` open
    // blocks until a writer appears — verify hangs MID-WALK, having
    // reported nothing). `O_NOFOLLOW` and `O_NONBLOCK` refuse both,
    // and the `Err(_)` arm below classifies them the same way it
    // already classifies `EACCES`: foreign, and still SEEN.
    let display = Path::new(OsStr::from_bytes(rel_for_log));
    match fsguard::at::regular_read(fanout, name, display) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let _ = writeln!(
                err,
                "gran verify: {} vanished during the walk (concurrent eviction); skipping",
                String::from_utf8_lossy(rel_for_log)
            );
            ScanOutcome::Vanished
        }
        Err(_) => ScanOutcome::Foreign {
            claimed: Some(claimed),
        },
        Ok(f) => match f.metadata() {
            Err(_) => ScanOutcome::Foreign {
                claimed: Some(claimed),
            },
            // A HARD LINK defeats every part of the open discipline:
            // it is not a symlink (so `O_NOFOLLOW` does not apply), it
            // does not block (so `O_NONBLOCK` is irrelevant), and
            // `fstat` calls it a regular file. It also needs NO RACE —
            // `link(2)` requires search permission on the target's
            // directory and write on the destination, not read on the
            // target and not root, and macOS has no
            // `protected_hardlinks` equivalent. So an attacker who can
            // write into `objects/` links any same-volume file to a
            // 64-hex name OF THEIR CHOOSING and this walk reports
            // either its BLAKE3 digest (a content-confirmation oracle
            // over a file they cannot read) or, past the size bound,
            // its exact length. Both land on stdout, under an
            // operator's privileges rather than theirs.
            //
            // Refused here, because the descriptor-relative walk
            // does NOT close it:
            // `openat(fanout_fd, name, O_NOFOLLOW)` opens a hard link
            // exactly as `open` does. Safe by construction: every
            // object this project writes is staged under `txn/` and
            // RENAMED into place, so a legitimate object always has
            // exactly one link.
            //
            // **`> 1`, NOT `!= 1`, and the difference is
            // load-bearing.** A file whose last
            // directory entry is removed while a descriptor is still
            // open reports a link count of ZERO — that is a concurrent
            // eviction by a live writer, the case the `NotFound` arm
            // above catches when it loses the race earlier. Folding it
            // in with the hard links would report a HEALTHY evicted
            // object as `foreign` and exit 1, inventing a finding out
            // of ordinary cache behaviour.
            //
            // **What this does NOT close, stated rather than implied:**
            // an attacker who links a victim file here and then waits
            // for the ORIGINAL pathname to go away (a temporary file,
            // say) leaves the planted leaf as the sole link, and it
            // passes. Nothing available at this layer distinguishes
            // that from a legitimately created object. The guard closes
            // the case that needs no cooperation from the victim; the
            // rest is a register row, not a claim of closure.
            Ok(meta) if meta.nlink() == 0 => {
                let _ = writeln!(
                    err,
                    "gran verify: {} was unlinked during the walk (concurrent eviction); \
                     skipping",
                    String::from_utf8_lossy(rel_for_log)
                );
                ScanOutcome::Vanished
            }
            Ok(meta) if meta.nlink() > 1 => ScanOutcome::Foreign {
                claimed: Some(claimed),
            },
            Ok(meta) => {
                let actual_size = meta.len();
                if actual_size > META_MAX_BYTES {
                    ScanOutcome::Oversized {
                        claimed,
                        actual_size,
                    }
                } else {
                    let mut buf = Vec::new();
                    match f.take(META_MAX_BYTES + 1).read_to_end(&mut buf) {
                        Err(_) => ScanOutcome::Foreign {
                            claimed: Some(claimed),
                        },
                        Ok(_) if buf.len() as u64 > META_MAX_BYTES => ScanOutcome::Oversized {
                            claimed,
                            actual_size: buf.len() as u64,
                        },
                        // The size travels with the bytes that were
                        // actually HASHED, never with the earlier
                        // `metadata` call: a digest that matches
                        // `claimed` pins the content, and therefore its
                        // length, so `buf` is authoritative while
                        // `meta.len()` describes whatever the file was
                        // before the read. They differ only if the file
                        // changed in between — and it is precisely that
                        // case where recording the stale figure would
                        // write a size into the index that disagrees
                        // with the verified bytes.
                        Ok(_) => ScanOutcome::Hashed {
                            claimed,
                            actual_digest: GrainId::of(&buf),
                            actual_size: buf.len() as u64,
                        },
                    }
                }
            }
        },
    }
}

/// REPORT-ONLY object-integrity walk: re-hashes every entry
/// and reports `corrupt`/`foreign`/`oversized` findings, NEVER an index
/// finding. Shared by a STORE root (which has no index at all) and a
/// CACHE root whose writer lock is held by someone else, or whose index
/// exists and cannot be trusted. No mode of this verb mutates
/// anything — see the module doc.
///
/// # Errors
/// A `String` describing why `objects/` is unsafe to walk at all (see
/// [`refuse_symlinked_objects_dir`]) — never partial output.
fn report_only_walk(root: &VerifyRoot, err: &mut impl Write) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for entry in scan_objects(root, err)? {
        match entry.outcome {
            ScanOutcome::Vanished => {}
            ScanOutcome::Foreign { .. }
            | ScanOutcome::FanoutUnreadable { .. }
            | ScanOutcome::TopLevelUnreadable => {
                findings.push(finding(FindingKind::Foreign, entry.rel_path, "-", "-"));
            }
            ScanOutcome::Oversized { actual_size, .. } => {
                findings.push(finding(
                    FindingKind::Oversized,
                    entry.rel_path,
                    "-",
                    actual_size.to_string(),
                ));
            }
            ScanOutcome::Hashed {
                claimed,
                actual_digest,
                ..
            } => {
                if actual_digest != claimed {
                    findings.push(finding(
                        FindingKind::Corrupt,
                        entry.rel_path,
                        claimed.to_string(),
                        actual_digest.to_string(),
                    ));
                }
            }
        }
    }
    Ok(findings)
}

/// CACHE AUDIT mode: walk `objects/`, classify every entry against the
/// index [`Cache::open_for_verify`] already loaded, and REPORT. This
/// function writes NOTHING.
///
/// Having the index is what lets it report the three findings the
/// store-mode walk cannot — `adopted` (a file the index does not
/// know), `dropped` (an index entry whose file is gone) and
/// `size-mismatch` (indexed at a size the bytes disagree with) — on
/// top of the three it shares with that walk (`corrupt`, `foreign`,
/// `oversized`). It performs no unlink, no index write and no
/// truncation: the module doc states why repair waits on
/// descriptor-relative operations.
///
/// The caller holds the cache's writer lock for the whole call. That
/// is what makes the snapshot/journal pair a COHERENT read against a
/// concurrent compaction — it is not a licence to write, and nothing
/// here does.
///
/// # Errors
/// A `String` describing why `objects/` is unsafe to walk at all (see
/// [`refuse_symlinked_objects_dir`]) — checked BEFORE any entry is
/// classified, so a refusal means nothing was reported out of a tree
/// this walk could not trust.
fn audit_cache_against_index(
    root: &VerifyRoot,
    index_entries: Vec<(GrainId, u32)>,
    err: &mut impl Write,
) -> Result<Vec<Finding>, String> {
    let index_map: BTreeMap<GrainId, u32> = index_entries.into_iter().collect();
    let mut acc = AuditAccumulator::default();

    for entry in scan_objects(root, err)? {
        acc.handle_entry(entry, &index_map);
    }
    acc.find_dropped(&root.display, &index_map);

    Ok(acc.findings)
}

/// Mutable state threaded through one [`audit_cache_against_index`]
/// run — bundled into one struct so the per-entry classification
/// ([`Self::handle_entry`]) reads as a self-contained step rather than
/// a function with half a dozen accumulator parameters.
#[derive(Default)]
struct AuditAccumulator {
    findings: Vec<Finding>,
    /// Every id this walk actually SAW on disk, in ANY condition —
    /// hashed, corrupt, oversized, or present-but-unreadable.
    /// [`Self::find_dropped`] reports `dropped` for an indexed id only
    /// when it is absent from this set: a file that is there but could
    /// not be read is not a file that is gone, and reporting it
    /// `dropped` would be a second finding for one entry that is
    /// already reported.
    seen_ids: std::collections::BTreeSet<GrainId>,
    /// Two-hex fanout prefixes this run could not enumerate
    /// ([`ScanOutcome::FanoutUnreadable`]) — [`Self::find_dropped`]
    /// must not conclude `dropped` for any indexed id under one of
    /// these, since the run never actually looked at that part of the
    /// disk.
    unreadable_fanouts: std::collections::BTreeSet<String>,
    /// Set once by [`ScanOutcome::TopLevelUnreadable`] — an entry
    /// at the top of `objects/` itself could not be read, before any
    /// name (so no `dir_hex`) was available. Unlike `unreadable_fanouts`,
    /// this has no prefix to scope the doubt to: [`Self::find_dropped`]
    /// must treat every indexed id as possibly-unseen this run rather
    /// than report one `dropped` under whatever fanout this entry would
    /// have named.
    top_level_unreadable: bool,
}

impl AuditAccumulator {
    /// Classify one scanned entry against `index_map` and update every
    /// accumulator accordingly.
    fn handle_entry(&mut self, entry: ScanEntry, index_map: &BTreeMap<GrainId, u32>) {
        match entry.outcome {
            ScanOutcome::Vanished => {}
            ScanOutcome::Foreign { claimed } => {
                self.findings
                    .push(finding(FindingKind::Foreign, entry.rel_path, "-", "-"));
                // A validated name that merely failed to open/stat/read
                // is still an object we KNOW is on disk — count it seen
                // so `find_dropped()` never ALSO reports it `dropped`
                // for the same transient failure.
                if let Some(id) = claimed {
                    self.seen_ids.insert(id);
                }
            }
            ScanOutcome::FanoutUnreadable { dir_hex } => {
                self.findings
                    .push(finding(FindingKind::Foreign, entry.rel_path, "-", "-"));
                self.unreadable_fanouts.insert(dir_hex);
            }
            ScanOutcome::TopLevelUnreadable => {
                self.findings
                    .push(finding(FindingKind::Foreign, entry.rel_path, "-", "-"));
                self.top_level_unreadable = true;
            }
            ScanOutcome::Oversized {
                claimed,
                actual_size,
            } => {
                self.findings.push(finding(
                    FindingKind::Oversized,
                    entry.rel_path,
                    "-",
                    actual_size.to_string(),
                ));
                // EXPLICIT, and load-bearing: nothing else records an
                // oversized object as seen. Without it an INDEXED oversized object is reported
                // `oversized` here and `dropped` again by
                // `find_dropped()` — two findings for one file that is
                // sitting right there.
                self.seen_ids.insert(claimed);
            }
            ScanOutcome::Hashed {
                claimed,
                actual_digest,
                actual_size,
            } => {
                self.seen_ids.insert(claimed);
                if actual_digest != claimed {
                    self.findings.push(finding(
                        FindingKind::Corrupt,
                        entry.rel_path,
                        claimed.to_string(),
                        actual_digest.to_string(),
                    ));
                    return;
                }
                self.handle_hashed_and_verified(claimed, actual_size, entry.rel_path, index_map);
            }
        }
    }

    /// The sub-case of [`Self::handle_entry`] reached once an entry has
    /// been re-hashed and the digest MATCHES its claimed id: either
    /// `adopted` (on disk, not in the index), `size-mismatch` (indexed
    /// at the wrong size), or healthy — no finding at all.
    fn handle_hashed_and_verified(
        &mut self,
        claimed: GrainId,
        actual_size: u64,
        rel_path: Vec<u8>,
        index_map: &BTreeMap<GrainId, u32>,
    ) {
        match index_map.get(&claimed) {
            None => {
                self.findings.push(finding(
                    FindingKind::Adopted,
                    rel_path,
                    "-",
                    claimed.to_string(),
                ));
            }
            Some(&recorded) => {
                // `actual_size` was already bounded to `META_MAX_BYTES`
                // (far under u32::MAX) by `classify_object_file()`, so
                // this narrowing cannot fail in practice — kept as a
                // safe fallback rather than an unwrap/indexing panic
                // (coding-standards rule 3).
                let actual_u32 = u32::try_from(actual_size).unwrap_or(u32::MAX);
                if recorded != actual_u32 {
                    self.findings.push(finding(
                        FindingKind::SizeMismatch,
                        rel_path,
                        recorded.to_string(),
                        actual_u32.to_string(),
                    ));
                }
            }
        }
    }

    /// DROPPED: every id in the loaded index that the walk never saw on
    /// disk. The path is DERIVED from the id (`cache::object_path()`) —
    /// there is no directory entry to read one from, the file is gone.
    /// An id whose fanout dir this run could not enumerate
    /// (`self.unreadable_fanouts`) is skipped entirely — not reported:
    /// the run never actually saw that part of the disk, so
    /// absence-here is not evidence of absence. When the TOP-LEVEL
    /// listing itself had an unreadable entry (`self.top_level_unreadable`
    /// — no `dir_hex` to scope to), the same reasoning applies to EVERY
    /// id: nothing is concluded `dropped` this run at all.
    fn find_dropped(&mut self, root: &Path, index_map: &BTreeMap<GrainId, u32>) {
        if self.top_level_unreadable {
            return;
        }
        for id in index_map.keys() {
            if self.seen_ids.contains(id) {
                continue;
            }
            let hex = id.digest_hex();
            if self.unreadable_fanouts.contains(&hex[..2]) {
                continue;
            }
            let full = cache::object_path(root, id);
            let rel = full.strip_prefix(root).map_or_else(
                |_| b"objects/?".to_vec(),
                |p| p.as_os_str().as_bytes().to_vec(),
            );
            self.findings
                .push(finding(FindingKind::Dropped, rel, id.to_string(), "-"));
        }
    }
}

/// STORE mode: a read-only marker check
/// ([`store::Store::open_for_verify`]), then the object walk. A store
/// has no index, so `corrupt`, `foreign` and `oversized` are the only
/// kinds it can produce. A refused walk (a symlinked `objects/`) is
/// cannot-open, exit 2 — never reported as a clean or partial run.
fn run_store(root: &VerifyRoot, out: &mut impl Write, err: &mut impl Write) -> u8 {
    if let Err(e) = crate::store::Store::open_for_verify(&root.dir, &root.display) {
        let _ = writeln!(err, "gran verify: {e}");
        return 2;
    }
    match report_only_walk(root, err) {
        Ok(findings) => write_findings(out, err, &findings),
        Err(msg) => {
            let _ = writeln!(err, "gran verify: {msg}");
            2
        }
    }
}

/// CACHE mode: three outcomes, not two. The writer lock is free AND
/// the index decodes → the full index-aware audit. The lock is free
/// and the index does NOT decode → the index file is itself a
/// finding, and the object walk runs WITHOUT it. The lock is held by
/// someone else → object-integrity findings only.
///
/// A refused walk (a symlinked `objects/`) is cannot-open, exit 2 —
/// the same rule `run_store()` follows, never reported as a clean or
/// partial run.
fn run_cache(root: &VerifyRoot, out: &mut impl Write, err: &mut impl Write) -> u8 {
    match Cache::open_for_verify(&root.dir, &root.display) {
        Ok(VerifyCache::WithIndex { index, .. }) => match index {
            VerifyIndex::Trusted(index) => {
                match audit_cache_against_index(root, index.entries, err) {
                    Ok(findings) => write_findings(out, err, &findings),
                    Err(msg) => {
                        let _ = writeln!(err, "gran verify: {msg}");
                        2
                    }
                }
            }
            // The index exists and cannot be trusted. Reporting it is
            // the whole point: collapsed to "an empty index", a cache
            // with a corrupt snapshot and an empty `objects/` verifies
            // CLEAN, exit 0, in silence. And the comparison is SKIPPED
            // rather than run against the damage — every `adopted` and
            // `dropped` line it produced would be an artefact of the
            // corruption, burying the one finding that is real.
            VerifyIndex::Untrusted { rel_path, detail } => {
                let _ = writeln!(
                    err,
                    "gran verify: {rel_path} cannot be trusted ({detail}); reporting it and \
                     falling back to object-integrity findings only — comparing objects \
                     against a damaged index would report most of them adopted or dropped, \
                     which describes the damage rather than the objects"
                );
                match report_only_walk(root, err) {
                    Ok(walk_findings) => {
                        let mut findings = vec![finding(
                            FindingKind::Foreign,
                            rel_path.as_bytes().to_vec(),
                            "-",
                            "-",
                        )];
                        findings.extend(walk_findings);
                        write_findings(out, err, &findings)
                    }
                    Err(msg) => {
                        let _ = writeln!(err, "gran verify: {msg}");
                        2
                    }
                }
            }
        },
        Ok(VerifyCache::ReportOnly) => {
            let _ = writeln!(
                err,
                "gran verify: the cache's writer lock is held by another process; reporting \
                 object-integrity findings only — the index comparison needs the lock \
                 (snapshot+journal have no generation permitting a coherent lockless read \
                 during compaction). Never blocks."
            );
            match report_only_walk(root, err) {
                Ok(findings) => write_findings(out, err, &findings),
                Err(msg) => {
                    let _ = writeln!(err, "gran verify: {msg}");
                    2
                }
            }
        }
        Err(e) => {
            let _ = writeln!(err, "gran verify: {e}");
            2
        }
    }
}

/// The findings on `out`: exit 1 with findings, 0 without. A report that
/// cannot be written (a closed pipe, a full disk) is cannot-complete, exit 2,
/// with the reason on `err`: the findings were not delivered, so neither
/// clean nor findings is true of what the caller saw.
fn write_findings(out: &mut impl Write, err: &mut impl Write, findings: &[Finding]) -> u8 {
    if findings.is_empty() {
        return 0;
    }
    let written = findings
        .iter()
        .try_for_each(|f| writeln!(out, "{}", encode_finding_line(f)))
        .and_then(|()| out.flush());
    if let Err(e) = written {
        let _ = writeln!(err, "gran verify: cannot write findings to stdout: {e}");
        return 2;
    }
    u8::from(!findings.is_empty())
}

/// The marker [`VerifyRoot::kind`] found at a verification root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootKind {
    /// A granary store: STORE mode.
    Store,
    /// A granary cache: CACHE mode.
    Cache,
}

/// A bounded listing of a held verification directory.
#[derive(Debug)]
pub struct VerifyChildren {
    /// The entries in directory stream order, excluding `.` and `..`.
    pub entries: Vec<VerifyChild>,
    /// Whether the stream contained more names than the requested limit.
    pub capped: bool,
}

/// A child name and the result of statting it without following symlinks.
#[derive(Debug)]
pub struct VerifyChild {
    /// The native name directly under the listed directory.
    pub name: OsString,
    /// Metadata at the time of the stat, or that entry's stat error.
    pub metadata: io::Result<VerifyChildMetadata>,
}

/// A child's kind and display metadata from a single no-follow stat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyChildMetadata {
    /// A directory.
    Directory {
        /// The observed `(device, inode)`, for stale-row detection.
        identity: (u64, u64),
    },
    /// A regular file.
    Regular {
        /// The length in bytes.
        size: u64,
    },
    /// A symlink.
    Symlink,
    /// A FIFO, socket, device or other file type.
    Other,
}

impl VerifyChildMetadata {
    #[expect(
        clippy::unnecessary_cast,
        reason = "stat field widths vary across targets"
    )]
    #[cfg_attr(
        target_vendor = "apple",
        expect(
            clippy::cast_sign_loss,
            reason = "match MetadataExt::dev's sign extension"
        )
    )]
    fn from_stat(stat: &nix::sys::stat::FileStat) -> io::Result<Self> {
        Ok(match fsguard::at::stat_kind(stat) {
            fsguard::at::EntryKind::Directory => Self::Directory {
                identity: (stat.st_dev as u64, stat.st_ino as u64),
            },
            fsguard::at::EntryKind::Regular => Self::Regular {
                size: u64::try_from(stat.st_size)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
            },
            fsguard::at::EntryKind::Symlink => Self::Symlink,
            fsguard::at::EntryKind::Other => Self::Other,
        })
    }
}

/// A verification root anchored ONCE: an open descriptor for the
/// directory, plus a display path for diagnostics. Every read a verify
/// run makes — the markers, the cache's `lock`, `index/` and its two
/// files, `objects/`, each fanout and each object — is relative to this
/// descriptor, one component at a time and never following a symlink, so
/// the directory verified is the directory anchored: one renamed away
/// afterwards is still the one read, and one renamed INTO the path is
/// never read at all.
#[derive(Debug)]
pub struct VerifyRoot {
    dir: fs::File,
    display: PathBuf,
}

impl VerifyRoot {
    /// Anchor the directory at `path`, refusing a symlink at its final
    /// component. The open pairs `O_DIRECTORY` with `O_NOFOLLOW`, so
    /// on Linux and macOS a final symlink gives `ENOTDIR` just as a
    /// regular file would. The interactive picker uses this after
    /// judging the directory it intends to verify.
    ///
    /// # Errors
    /// Whatever the open reports.
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::anchor(path, false)
    }

    /// `gran verify`'s own anchor: a symlink at the final component is
    /// resolved ONCE, as the path-based command always has, and the
    /// result is pinned like any other.
    fn open_following(path: &Path) -> io::Result<Self> {
        Self::anchor(path, true)
    }

    fn anchor(path: &Path, follow: bool) -> io::Result<Self> {
        Ok(Self {
            dir: fsguard::at::anchor(path, follow)?,
            display: path.to_owned(),
        })
    }

    /// List up to `limit` children of this directory using a fresh reader.
    ///
    /// Each child keeps its own stat error. Each listing opens a readable
    /// descriptor of `.` relative to this root for the stream and stats.
    ///
    /// # Errors
    /// Opening or reading the directory stream failed.
    pub fn children(&self, limit: usize) -> io::Result<VerifyChildren> {
        let reader = fsguard::at::directory(&self.dir, OsStr::new("."))?;
        #[expect(
            unsafe_code,
            reason = "the bounded listing uses a fresh dot handle that stays local to this call"
        )]
        // SAFETY: reader has its own open file description and stays local.
        let (entries, capped) = unsafe { fsguard::at::list_bounded(&reader, limit) }?;
        let entries = entries
            .into_iter()
            .map(|(name, stat)| VerifyChild {
                name,
                metadata: stat.and_then(|stat| VerifyChildMetadata::from_stat(&stat)),
            })
            .collect();
        Ok(VerifyChildren { entries, capped })
    }

    /// Open the directory currently named by a single child name.
    ///
    /// The lookup is relative to this descriptor and refuses symlinks.
    ///
    /// # Errors
    /// `InvalidInput` for an empty name, `.`, `..` or a name containing
    /// a slash. Otherwise whatever the open reports.
    pub fn open_child(&self, name: &OsStr) -> io::Result<Self> {
        let bytes = name.as_bytes();
        if matches!(bytes, b"" | b"." | b"..") || bytes.contains(&b'/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a child name",
            ));
        }
        Ok(Self {
            dir: fsguard::at::search_directory(&self.dir, name)?,
            display: self.path().join(name),
        })
    }

    /// Open the parent of this held directory.
    ///
    /// The lexical parent is used as the display label if it opens to the
    /// same directory. Otherwise the label appends `/..` to this root's.
    ///
    /// # Errors
    /// The descriptor-relative parent open failed.
    pub fn open_parent(&self) -> io::Result<Self> {
        let mut parent = Self {
            dir: fsguard::at::search_directory(&self.dir, OsStr::new(".."))?,
            display: self.path().join(".."),
        };
        if let Some(label) = self.path().parent()
            && let Ok(id) = parent.identity()
            && Self::open(label)
                .and_then(|root| root.identity())
                .is_ok_and(|found| found == id)
        {
            label.clone_into(&mut parent.display);
        }
        Ok(parent)
    }

    /// The anchored directory's `(device, inode)`, from the held
    /// descriptor, for a caller comparing it with what it listed.
    ///
    /// # Errors
    /// The `fstat` failed.
    pub fn identity(&self) -> io::Result<(u64, u64)> {
        let meta = self.dir.metadata()?;
        Ok((meta.dev(), meta.ino()))
    }

    /// The root's display path, used in diagnostics.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.display
    }

    /// Root-type detection, without scanning: a store marker selects
    /// STORE mode; a cache marker selects CACHE mode; neither is
    /// `Ok(None)`.
    ///
    /// # Errors
    /// The refusal `gran verify` reports, without its `gran verify: `
    /// prefix: BOTH markers present (ambiguous — a dual-marker directory
    /// would otherwise let the store silently win, and STORE mode cannot
    /// report the three index findings a cache root's operator is running
    /// this for), or EITHER one unreadable, because the root's TYPE is
    /// then undetermined and dispatching on the other runs the wrong
    /// verification.
    pub fn kind(&self) -> Result<Option<RootKind>, String> {
        let store_marker = store::probe_store_marker_at(&self.dir, &self.display);
        let cache_marker = cache::probe_cache_marker_at(&self.dir, &self.display);
        match (store_marker, cache_marker) {
            // UNREADABLE IS CHECKED FIRST, and that ordering is
            // load-bearing. An unreadable marker of either kind leaves
            // the root's TYPE undetermined, so dispatching on the OTHER
            // one runs the wrong verification against a directory this
            // process could not classify — an over-cap cache marker
            // beside a valid store marker would select STORE mode in
            // silence. "I could not read it" is not "it is not there".
            (MarkerProbe::Unreadable, _) => Err(unreadable_marker(&self.display, "store")),
            (_, MarkerProbe::Unreadable) => Err(unreadable_marker(&self.display, "cache")),
            (MarkerProbe::Present, MarkerProbe::Present) => Err(format!(
                "{} holds BOTH a store marker and a cache marker — ambiguous, refusing",
                self.display.display()
            )),
            (MarkerProbe::Present, MarkerProbe::Absent) => Ok(Some(RootKind::Store)),
            (MarkerProbe::Absent, MarkerProbe::Present) => Ok(Some(RootKind::Cache)),
            (MarkerProbe::Absent, MarkerProbe::Absent) => Ok(None),
        }
    }

    /// Verify this directory and return the exit status and the kind used.
    ///
    /// The status is the same as [`run_verify_root`]. If marker detection
    /// refused the directory, the kind is `None`.
    #[must_use]
    pub fn verify(&self, out: &mut impl Write, err: &mut impl Write) -> (u8, Option<RootKind>) {
        let kind = detect_root_kind(self, err);
        let status = match kind {
            None => 2,
            Some(RootKind::Store) => run_store(self, out, err),
            Some(RootKind::Cache) => run_cache(self, out, err),
        };
        (status, kind)
    }
}

fn unreadable_marker(root: &Path, kind: &str) -> String {
    format!(
        "{}'s {kind} marker exists and could not be read (over the size bound, not utf-8, not \
         a regular file, or a symlink) — the root's type is undetermined, refusing",
        root.display()
    )
}

fn neither_marker(root: &Path) -> String {
    format!(
        "{} is neither a granary store nor a granary cache (no recognizable marker)",
        root.display()
    )
}

/// [`VerifyRoot::kind`], reported the way `gran verify` reports it.
fn detect_root_kind(root: &VerifyRoot, err: &mut impl Write) -> Option<RootKind> {
    let refusal = match root.kind() {
        Ok(Some(kind)) => return Some(kind),
        Ok(None) => neither_marker(&root.display),
        Err(message) => message,
    };
    let _ = writeln!(err, "gran verify: {refusal}");
    None
}

/// A symlinked structural directory (`objects/` for either root kind,
/// `index/` for a cache root) is a REFUSAL, never a finding: verify
/// must not walk, hash or report through one at all.
/// `Store::open_for_verify` and `Cache::open_for_verify` each refuse it
/// before touching the directory, and the object walk (`scan_objects`)
/// refuses it again on its own (`refuse_symlinked_objects_dir`).
/// A refusal is cannot-open (exit 2), the same class an incompatible
/// marker already is, never reported as clean (exit 0) or as ordinary
/// findings (exit 1).
///
/// Exit status: 0 clean, 1 findings, 2 cannot-open or the findings could
/// not be written.
#[must_use]
pub fn run_verify_root(root: &VerifyRoot, out: &mut impl Write, err: &mut impl Write) -> u8 {
    root.verify(out, err).0
}

/// Anchor `root` and verify it. A root that cannot be anchored is
/// cannot-open. An absent one has no marker of either kind, as before;
/// any other open failure (not a directory, no search permission) is
/// named with the OS error, because no marker was ever read.
fn run_verify_with(root: &Path, out: &mut impl Write, err: &mut impl Write) -> u8 {
    match VerifyRoot::open_following(root) {
        Ok(anchored) => run_verify_root(&anchored, out, err),
        Err(e) => {
            let refusal = if e.kind() == io::ErrorKind::NotFound {
                neither_marker(root)
            } else {
                format!(
                    "{} cannot be opened as a directory ({e}) — refusing",
                    root.display()
                )
            };
            let _ = writeln!(err, "gran verify: {refusal}");
            2
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Runs once, after `objects/` is pinned and before it is listed.
    pub(super) static AFTER_OBJECTS_OPEN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);

    /// Runs once, between `objects/`'s listing and the first fanout
    /// open, so a test can swap a fanout at exactly that moment.
    pub(super) static AFTER_TOP_LEVEL_LISTING: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
fn after_objects_open() {
    if let Some(hook) = AFTER_OBJECTS_OPEN.with_borrow_mut(Option::take) {
        hook();
    }
}

#[cfg(test)]
fn after_top_level_listing() {
    if let Some(hook) = AFTER_TOP_LEVEL_LISTING.with_borrow_mut(Option::take) {
        hook();
    }
}

/// `gran verify <store-or-cache-root>`'s library entry point: the report on
/// stdout, diagnostics on stderr, written directly: a stderr that never
/// drains can block it, including on the line saying the findings could not
/// be written. A caller that needs a bound passes its own writer to
/// [`run_verify_reporting`], as `gran verify` does.
/// Exit code: 0 clean, 1 findings, 2 cannot-open or the findings could not
/// be written.
#[must_use]
pub fn run_verify(root: &Path) -> ExitCode {
    run_verify_reporting(root, &mut io::stderr())
}

/// [`run_verify`] with its diagnostics on `err`, for a caller that delivers
/// them itself (`gran verify` bounds each line it writes to stderr).
/// Exit code: 0 clean, 1 findings, 2 cannot-open or the findings could not
/// be written.
#[must_use]
pub fn run_verify_reporting(root: &Path, err: &mut impl Write) -> ExitCode {
    let mut stdout = io::stdout();
    ExitCode::from(run_verify_with(root, &mut stdout, err))
}

#[cfg(test)]
mod tests;
