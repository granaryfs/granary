// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Misreading the kernel's account of what is mounted decides a mount state
//! the path does not have — a target reported free while a filesystem is
//! mounted there, and a FUSE mount labelled `gran` reported as gone while it stands.
//!
//! **What this module deliberately does NOT list among those
//! consequences:** *"detaching a filesystem this process did not attach"*.
//! That claim fails twice over: `SOURCE=gran` is a LABEL and not proof of
//! ownership (`findmnt_rows_at_target`'s own doc says so), and `gran umount`
//! is a different process from the daemon, so "this process" is the wrong
//! discriminator. That failure also needs the parent's POLICY
//! (`umount_preflight_verdict`) to be wrong, so claiming it here would
//! misattribute it.
//!
//! Mount preflight and control-mount observation read `/proc/self/mountinfo`
//! through `read_bounded` and `granary_fuse::mountinfo_rows_at`.
//! `still_mounted_via_findmnt` reads `findmnt -rno TARGET,FSTYPE,SOURCE`
//! through `classify_findmnt_exit` and `findmnt_rows_at_target`. Mountinfo
//! uses octal path escapes (`\040`), while findmnt uses hex (`\x20`).
//!
//! **What the parent keeps, because it is policy and not observation.**
//! `TargetRows` reports what the rows SAY; `umount_preflight_verdict` and
//! `umount_postcheck_verdict` decide what that PERMITS, and they deliberately
//! disagree about `AllGran`. `refuse_if_nonempty` and `first_entry_verdict`
//! read a DIRECTORY, not a table, and stay with the pre-flight whose
//! invariant they implement.
//!
//! Inbound names — what `attach` reads back: `TargetRows` (and its `Absent`,
//! `AllGran` and `Mixed` variants, and `Mixed`'s `any_gran` field, none of
//! which a lexical seam measure can see), `still_mounted_via_findmnt` and
//! `refuse_if_already_mounted`, `refuse_if_mounted_at`, `ControlMount`, `control_mounts`,
//! `mount_namespace`, `Place`, `place_of`, `MountRecord`, `mount_record` and
//! `boot_id`. Control observation reuses the strict FUSE parser;
//! `umount_control_target` in the parent decides owner wait or root detach.
//!
//! **Reach into the parent.** Production uses one parent item,
//! `MountPreflightError`, from both arms of `refuse_if_already_mounted` and
//! from `refuse_if_mounted_in`. The tests also use `umount_control_target` and
//! `MountScratchDir`. This module has no error type of its own, because that
//! would move `AlreadyMounted` and `MountCheckUnsupported` out of the parent's
//! refusal payload.

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use granary_client::open_regular_read;

use super::MountPreflightError;

#[cfg(test)]
mod tests;

/// The kernel mount owner's identity, independent of inode presentation ids.
#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ControlMount {
    pub key: granary_core::mount_control::MountKey,
    pub owner: u32,
    pub configured: bool,
    /// Finds this mount again after it was moved, and tells it from a later
    /// one with the same numbers.
    pub identity: granary_fuse::MountIdentity,
}

/// Recognizes `GranaryFS` source labels. A label cannot establish mount identity.
fn is_gran_source(source: &[u8]) -> bool {
    source == b"gran" || granary_client::ConfiguredVolume::parse(source).is_ok()
}

/// Whether the row looks like a mount of `GranaryFS`. Only its serving process
/// or its record can confirm that.
#[cfg(target_os = "linux")]
pub(super) fn is_candidate(row: &granary_fuse::MountRow<'_>) -> bool {
    matches!(row.filesystem, b"fuse" | b"fuse.gran") && is_gran_source(row.source)
}

/// Reads the owners and sources of the mounts at `path`. A foreign mount there is an error.
#[cfg(any(test, target_os = "linux"))]
pub(super) fn control_mounts_in(
    bytes: &[u8],
    path: &Path,
    namespace: (u64, u64),
) -> std::io::Result<Vec<ControlMount>> {
    control_mounts_of(&granary_fuse::mountinfo_rows_at(bytes, path)?, namespace)
}

/// The owners and sources of the mounts in these rows of one path.
#[cfg(any(test, target_os = "linux"))]
fn control_mounts_of(
    rows: &[granary_fuse::MountRow<'_>],
    namespace: (u64, u64),
) -> std::io::Result<Vec<ControlMount>> {
    if rows
        .iter()
        .any(|row| !row.fuse || !is_gran_source(row.source))
    {
        return Err(std::io::Error::other(
            "refusing: the target carries a mount that is not GranaryFS's",
        ));
    }
    rows.iter()
        .map(|row| control_mount(row, namespace))
        .collect()
}

/// The owner and numbers of the mount in one row.
#[cfg(any(test, target_os = "linux"))]
pub(super) fn control_mount(
    row: &granary_fuse::MountRow<'_>,
    namespace: (u64, u64),
) -> std::io::Result<ControlMount> {
    let mut owners = row
        .super_options
        .split(|b| *b == b',')
        .filter_map(|option| option.strip_prefix(b"user_id="));
    let first = owners.next();
    let owner = first
        .and_then(|digits| std::str::from_utf8(digits).ok())
        .filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|digits| digits.parse::<u32>().ok());
    let (Some(owner), None) = (owner, owners.next()) else {
        return Err(std::io::Error::other(
            "refusing: missing, duplicate or malformed FUSE user_id",
        ));
    };
    if namespace.1 == 0 || row.mount_id == 0 {
        return Err(std::io::Error::other(
            "refusing: invalid mount namespace or mount id",
        ));
    }
    Ok(ControlMount {
        owner,
        configured: row.source != b"gran",
        key: granary_core::mount_control::MountKey {
            namespace_dev: namespace.0,
            namespace_ino: namespace.1,
            mount_id: row.mount_id,
            fuse_major: row.device.0,
            fuse_minor: row.device.1,
        },
        identity: granary_fuse::MountIdentity::of_row(row),
    })
}

#[cfg(target_os = "linux")]
#[expect(
    clippy::disallowed_methods,
    reason = "read-only followed metadata of the kernel mount namespace link; no mounted-root access"
)]
pub(super) fn mount_namespace() -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let namespace = std::fs::metadata("/proc/self/ns/mnt")?;
    Ok((namespace.dev(), namespace.ino()))
}

#[cfg(target_os = "linux")]
pub(super) fn control_mounts(path: &Path) -> std::io::Result<Vec<ControlMount>> {
    control_mounts_in(&read_mountinfo()?, path, mount_namespace()?)
}

#[cfg(target_os = "linux")]
pub(super) fn read_mountinfo() -> std::io::Result<Vec<u8>> {
    let file = open_regular_read(Path::new("/proc/self/mountinfo"))?;
    read_bounded(file, MOUNTINFO_MAX_BYTES)
}

/// The number that the kernel draws at each boot, as it writes it.
#[cfg(target_os = "linux")]
pub(super) fn boot_id() -> std::io::Result<Vec<u8>> {
    let file = open_regular_read(Path::new("/proc/sys/kernel/random/boot_id"))?;
    let id = read_bounded(file, 64)?.trim_ascii().to_vec();
    if id.is_empty() {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(id)
}

/// Where a mount is, in one reading of the whole mount table.
#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// At the path that was asked for, on top or covered.
    Here,
    /// Only at other paths.
    Elsewhere,
    Gone,
}

/// Looks for the mount at `path` and at every other one.
#[cfg(any(test, target_os = "linux"))]
fn place_in(
    bytes: &[u8],
    identity: granary_fuse::MountIdentity,
    path: &Path,
) -> std::io::Result<Place> {
    let mut place = Place::Gone;
    for row in granary_fuse::mountinfo_rows(bytes)? {
        if identity.matches_row(&row) {
            if row.is_at(path)? {
                return Ok(Place::Here);
            }
            place = Place::Elsewhere;
        }
    }
    Ok(place)
}

/// Reads the mount table for [`place_in`].
#[cfg(target_os = "linux")]
pub(super) fn place_of(
    identity: granary_fuse::MountIdentity,
    path: &Path,
) -> std::io::Result<Place> {
    place_in(&read_mountinfo()?, identity, path)
}

/// What the mount table says about one mount, in the form in which its serving
/// process saves it.
#[cfg(any(test, target_os = "linux"))]
#[derive(Debug)]
pub(super) struct MountRecord {
    pub mount: ControlMount,
    /// Compared byte for byte with the saved record and never decoded. The
    /// path comes last, because it is the only value that can hold a newline.
    pub text: Vec<u8>,
}

/// The first line of a record. In this form, the process that writes the record
/// holds a lock on it as long as it can serve the mount, and it answers the
/// question of `gran status`.
#[cfg(any(test, target_os = "linux"))]
const RECORD_FORM: &[u8] = b"granary-mount-v2";
/// The first line before that. The rest was the same, but only a mount by name
/// had a record.
#[cfg(any(test, target_os = "linux"))]
const EARLIER_FORM: &[u8] = b"granary-mount-v1";

#[cfg(any(test, target_os = "linux"))]
impl MountRecord {
    /// The record as the version of `gran` before this one wrote it. That
    /// version recorded only mounts by name.
    pub(super) fn earlier_text(&self) -> Option<Vec<u8>> {
        let rest = self.text.strip_prefix(RECORD_FORM)?;
        self.mount.configured.then(|| [EARLIER_FORM, rest].concat())
    }
}

/// Builds the record of the only mount at `path`. `None` if nothing is mounted
/// there.
///
/// # Errors
/// Refuses a mount that is not a whole volume with a mark, a second mount at
/// `path`, and a mount that is attached to this one.
#[cfg(any(test, target_os = "linux"))]
pub(super) fn mount_record_in(
    bytes: &[u8],
    path: &Path,
    namespace: (u64, u64),
    boot_id: &[u8],
) -> std::io::Result<Option<MountRecord>> {
    let refused = |reason| Err(std::io::Error::other(reason));
    let mut attached_to = Vec::new();
    let mut here = Vec::new();
    for row in granary_fuse::mountinfo_rows(bytes)? {
        attached_to.push(row.parent_id);
        if row.is_at(path)? {
            here.push(row);
        }
    }
    let mounts = control_mounts_of(&here, namespace)?;
    let (mount, row) = match (mounts.as_slice(), here.as_slice()) {
        ([], []) => return Ok(None),
        ([mount], [row]) => (*mount, row),
        _ => return refused("refusing: more than one mount is at this path"),
    };
    if attached_to.contains(&row.mount_id) {
        return refused("refusing: another mount is on top of this one or inside it");
    }
    let Some(text) = record_text(row, &mount, path, namespace, boot_id) else {
        return refused("refusing: this mount does not carry the mark of gran mount");
    };
    if row.root != b"/" {
        return refused(if mount.configured {
            "refusing: this is not a whole volume mounted by name"
        } else {
            "refusing: this is not a whole volume"
        });
    }
    Ok(Some(MountRecord { mount, text }))
}

/// The text of the record of one mount. `None` if it does not carry a mark.
#[cfg(any(test, target_os = "linux"))]
pub(super) fn record_text(
    row: &granary_fuse::MountRow<'_>,
    mount: &ControlMount,
    path: &Path,
    namespace: (u64, u64),
    boot_id: &[u8],
) -> Option<Vec<u8>> {
    let mark = mount.identity.mark()?;
    let mut text = [RECORD_FORM, b"\nboot="].concat();
    text.extend_from_slice(boot_id);
    text.extend_from_slice(
        format!(
            "\nnamespace={}:{}\nuser={}\nmount={}\ndevice={}:{}\nmark={mark}\nroot=",
            namespace.0, namespace.1, mount.owner, row.mount_id, row.device.0, row.device.1,
        )
        .as_bytes(),
    );
    text.extend_from_slice(row.root);
    text.extend_from_slice(b"\nsource=");
    text.extend_from_slice(row.source);
    text.extend_from_slice(b"\npath=");
    text.extend_from_slice(path.as_os_str().as_bytes());
    text.push(b'\n');
    Some(text)
}

/// Reads the mount table for [`mount_record_in`].
#[cfg(target_os = "linux")]
pub(super) fn mount_record(path: &Path, boot_id: &[u8]) -> std::io::Result<Option<MountRecord>> {
    mount_record_in(&read_mountinfo()?, path, mount_namespace()?, boot_id)
}

/// Read at most `limit + 1` bytes from `r`, refusing when that many are
/// actually read. The `limit + 1`th byte is what proves there is at
/// least one more the caller could not see — `Read::take(limit)` alone
/// cannot express this: it silently STOPS at its bound and reports
/// `Ok`, which turns "too big to check" into "nothing found" here, the
/// fail-open shape this project has paid for repeatedly. Pure over any
/// [`std::io::Read`], so it is tested on both platforms this repo targets even though its
/// real callers — `refuse_if_already_mounted`'s Linux arm (reading
/// `/proc/self/mountinfo`) and `still_mounted_via_findmnt_with` (reading
/// findmnt's piped stdout) — are not.
///
/// # Errors
/// Whatever the underlying read reports, or `InvalidData` naming the
/// bound when the read reaches `limit + 1` bytes.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "reachable in production via two callers — refuse_if_already_mounted's Linux \
                  arm (mount_preflight, its unconditional caller, is reachable from main()'s own \
                  \"mount\" dispatch) and still_mounted_via_findmnt_with (reachable only from \
                  target_os = \"linux\"-gated cmd_umount_linux) — neither of which is REACHABLE \
                  in production outside target_os = \"linux\", so this stays unreachable in a \
                  non-test build everywhere else; this module's own tests call it directly on \
                  every platform. still_mounted_via_findmnt_with itself compiles on every \
                  platform and carries a cfg_attr expectation, not a cfg gate"
    )
)]
fn read_bounded(r: impl std::io::Read, limit: u64) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut r.take(limit + 1), &mut buf)?;
    if buf.len() as u64 > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "exceeds the {limit}-byte bound; refusing rather than checking a truncated \
                 mount table, which could hide an existing mount and permit a double mount"
            ),
        ));
    }
    Ok(buf)
}

/// A generous bound on `/proc/self/mountinfo`'s size — this process's
/// own mount table, which it does not control the length of, but which
/// has no business running to hundreds of megabytes. Matches this
/// crate's other bounded reads' discipline (`MARKER_MAX_BYTES` et al.)
/// without borrowing their figure, which is sized for a different
/// format. Enforced by [`read_bounded`], which REFUSES rather than
/// silently truncating when a real mount table exceeds it.
#[cfg(target_os = "linux")]
const MOUNTINFO_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Returns the canonical mountpoint if it is absent from `/proc/self/mountinfo`.
///
/// # Errors
/// Refuses if path resolution, reading or checking the table fails, or if the
/// resolved path has a mount.
#[cfg(target_os = "linux")]
pub(super) fn refuse_if_already_mounted(mountpoint: &Path) -> Result<PathBuf, MountPreflightError> {
    // `mount_preflight` checked the final component with `symlink_metadata`.
    // `canonicalize` resolves the path for comparison with mountinfo's
    // resolved target. If a path component is replaced between resolutions,
    // the checks and the eventual mount can use different directories.
    #[expect(
        clippy::disallowed_methods,
        reason = "read-only path resolution for comparison with mountinfo's resolved target"
    )]
    // Resolves the target and reports a path-specific preflight I/O error on failure.
    fn canonical(path: &Path) -> Result<PathBuf, MountPreflightError> {
        std::fs::canonicalize(path).map_err(|e| MountPreflightError::Io {
            path: path.to_owned(),
            detail: e.to_string(),
        })
    }
    let real = canonical(mountpoint)?;
    refuse_if_mounted_at(&real, mountpoint)?;
    Ok(real)
}

/// Looks for a mount at the resolved path `target` in the mount table alone.
/// Nothing touches the path, because a mount there can be dead and never answer.
///
/// # Errors
/// Refuses a mount at `target`, or a table that cannot be read or checked. The
/// error names `mountpoint`, the path that was asked for.
#[cfg(target_os = "linux")]
pub(super) fn refuse_if_mounted_at(
    target: &Path,
    mountpoint: &Path,
) -> Result<(), MountPreflightError> {
    let bytes = read_mountinfo().map_err(|e| MountPreflightError::Io {
        path: Path::new("/proc/self/mountinfo").to_owned(),
        detail: e.to_string(),
    })?;
    refuse_if_mounted_in(&bytes, target, mountpoint)
}

/// Checks whether a complete mount table leaves the resolved target free.
#[cfg(any(test, target_os = "linux"))]
fn refuse_if_mounted_in(
    bytes: &[u8],
    target: &Path,
    mountpoint: &Path,
) -> Result<(), MountPreflightError> {
    let rows =
        granary_fuse::mountinfo_rows_at(bytes, target).map_err(|e| MountPreflightError::Io {
            path: Path::new("/proc/self/mountinfo").to_owned(),
            detail: e.to_string(),
        })?;
    if !rows.is_empty() {
        return Err(MountPreflightError::AlreadyMounted(mountpoint.to_owned()));
    }
    Ok(())
}

/// A NAMED mount-preflight refusal on every platform without a
/// `/proc/self/mountinfo` — never a silent skip.
#[cfg(not(target_os = "linux"))]
pub(super) fn refuse_if_already_mounted(mountpoint: &Path) -> Result<PathBuf, MountPreflightError> {
    let _ = mountpoint;
    Err(MountPreflightError::MountCheckUnsupported {
        os: std::env::consts::OS,
    })
}

/// One hex digit's value, either case, or `None`. Each digit is at most
/// 15, so `hi * 16 + lo` fits in a byte.
fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode findmnt(8) `--raw` hex escapes (`\x<code>`, e.g. `\x20`
/// for a space). The util-linux `fputs_nonblank` implementation
/// escapes blanks, backslashes and nonprinting characters. A backslash
/// without a complete hex escape makes the field invalid.
///
/// **Both hex cases are accepted, deliberately.** findmnt(8)'s own
/// contract is `\x<code>`; util-linux's current implementation emits
/// lowercase. Accepting only lowercase would be a hard refusal against
/// a conforming implementation that happened to emit uppercase, and
/// admitting uppercase here adds no ambiguity — this decodes a foreign
/// tool's output, not a canonical format whose accept set must stay
/// minimal.
///
/// **One pass, left to right — never rescanned.** A path that literally
/// contains the four bytes `\`, `x`, `2`, `0` arrives from findmnt as
/// `\x5cx20` (the backslash escaped, then the three literal bytes `x`,
/// `2`, `0`); a single pass decodes the `\x5c` down to one `\` byte and
/// copies `x`, `2`, `0` unchanged, which is correct. Decoding the result
/// a second time would turn that literal `x20` into a space, which
/// would be wrong.
///
/// `.get()` throughout, never indexing: this crate denies
/// `clippy::indexing_slicing`.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "reachable in production only via still_mounted_via_findmnt_with, itself \
                  reachable only from target_os = \"linux\"-gated cmd_umount_linux — this \
                  module's own tests call this function directly on every platform"
    )
)]
fn findmnt_unescape(field: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0usize;
    while let Some(&b) = field.get(i) {
        if b == b'\\' {
            if *field.get(i + 1)? != b'x' {
                return None;
            }
            let hi = hex_digit(*field.get(i + 2)?)?;
            let lo = hex_digit(*field.get(i + 3)?)?;
            out.push(hi * 16 + lo);
            i += 4;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Some(out)
}

/// Whether `fstype` (the raw FSTYPE column `findmnt -rno TARGET,FSTYPE,
/// SOURCE` reports, unescaped) names a FUSE-family filesystem.
/// Bare `fuse` is what a root `mount(2)` (this binary's own
/// privileged `gran mount` path) always registers as: `Subtype` is a
/// fusermount-group option the direct root path never passes.
/// `fuse.gran` is the other real shape, from the fusermount-group path.
/// Matching the FAMILY (`fuse` or any `fuse.<subtype>`), not the exact
/// string, is deliberate: this checks what a FUSE mount looks like, not
/// what THIS crate's own mount happens to be named, and a hypothetical
/// future subtype would still pass without another edit here.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from findmnt_rows_at_target, itself reachable in production only \
                  under target_os = \"linux\" (it COMPILES everywhere and carries the same \
                  cfg_attr expectation this one does; it is not cfg-gated) — this module's own \
                  tests call it directly with plain byte-slice fstype values on every platform, \
                  needing no findmnt binary anywhere near it"
    )
)]
pub(super) fn is_fuse_family_fstype(fstype: &[u8]) -> bool {
    fstype == b"fuse" || fstype.starts_with(b"fuse.")
}

/// What the rows naming one exact target say — which is not the same
/// question in the two places it is asked. The PRE-FLIGHT must know that
/// the thing `umount2` will detach is a `GranaryFS` mount; the POST-CHECK
/// must know whether any `GranaryFS` mount is still there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TargetRows {
    /// No row names this target.
    Absent,
    /// Every row naming this target is FUSE and has source `gran`.
    AllGran,
    /// Every row is FUSE with a `GranaryFS` source, and at least one names a configured volume.
    ConfiguredGran,
    /// At least one row naming this target is NOT a `GranaryFS` mount, so
    /// the target is over-mounted (or shares its name with something
    /// else). `any_gran` says whether a `GranaryFS` mount is among them.
    Mixed { any_gran: bool },
}

/// Classifies every matching row in `findmnt -rno TARGET,FSTYPE,SOURCE`.
/// A lower `GranaryFS` row cannot establish the type of an over-mounted
/// target. See [`TargetRows`] for the pre-flight and post-check rules.
///
/// A `GranaryFS` row has source `gran` or a configured volume name and a
/// FUSE-family type. The type check accepts plain `fuse` for root mounts
/// and rules out other filesystems that use the same source label.
///
/// **Why not `fuser`'s own `is_mounted`.** It is a private function
/// this crate has no access to, and it answers
/// `true` for a mount stuck in the `ENOTCONN` state, so a self-heal
/// guard built on it would read a wedged mount as healthy. This checks
/// the SAME mount table `findmnt` reads, independently.
///
/// Field values are decoded as bytes with [`findmnt_unescape`].
///
/// **Column framing is decided per matching row, before FSTYPE/SOURCE
/// are decoded, and requires EXACTLY three raw fields — no more, no
/// fewer.** Scoped to a row whose TARGET already matches — see the
/// field-count discussion below for why an unrelated
/// row's own framing must never reach this check at all. findmnt
/// escapes a space INSIDE a field as `\x20`, so a raw, unescaped space
/// byte in the row can only ever be a column separator — decoding a
/// field's escapes afterward can never turn a decoded byte back into a
/// column boundary the framing already fixed. The argv this parser's
/// input comes from is fixed at `-rno TARGET,FSTYPE,SOURCE`, and
/// libsmartcols (findmnt's own formatter) prints the separator after
/// every column that is not the last, whatever the cell holds — so a
/// well-formed row has exactly two raw separators, INCLUDING when a
/// column is empty (an empty SOURCE gives `"TARGET FSTYPE "`, three
/// fields with an empty third). That is what makes exactly-three safe
/// rather than merely stricter: a MATCHING row with a FOURTH raw field
/// is unaccounted-for input this parser has no argv-shaped explanation
/// for, not a row to fold the extra bytes into SOURCE — folding it
/// would be fail-closed for the PRE-FLIGHT (an unauthorized row is
/// refused either way) but fail-OPEN for the POST-CHECK, where the
/// folded, unrecognized source would make a genuinely still-mounted row
/// read as `Mixed { any_gran: false }`, which maps to "the mount is
/// gone."
/// The same bytes cannot mean two different things depending on which
/// call site reads them, so this refuses instead — see
/// `findmnt_rows_at_target_is_none_for_a_matching_row_with_a_fourth_raw_field`
/// below.
///
/// `None` means the output could not be parsed and NOTHING may be
/// concluded from it: a TARGET field whose [`findmnt_unescape`] fails,
/// on ANY row (the row might still be ours, whatever
/// its own field count), or — only for a row whose decoded TARGET
/// actually matches — a field count other than exactly three, or an
/// FSTYPE or SOURCE whose [`findmnt_unescape`] fails. A row whose
/// decoded TARGET plainly names some OTHER mount is skipped outright,
/// whatever its own field count or the rest of its bytes — see the
/// field-count discussion below. Skipping a malformed row instead of
/// returning `None` for a row that COULD be ours would let an
/// unreadable possible match become a false conclusion that the mount
/// is absent.
///
/// **TARGET is decoded and compared BEFORE
/// FSTYPE/SOURCE are decoded at all, for every row.** Decoding all
/// three fields up front would let ONE row anywhere in the WHOLE mount
/// table whose FSTYPE or SOURCE fails to decode make this return `None`
/// for every other row too — including rows for completely unrelated
/// mounts: a healthy `GranaryFS` mount would become un-unmountable because
/// of some OTHER filesystem's odd row, and a SUCCESSFUL detach would
/// report "could not verify the unmount". Deciding TARGET first and
/// `continue`-ing past a non-matching row WITHOUT decoding its
/// FSTYPE/SOURCE keeps every fail-closed property that matters — a row
/// whose OWN target cannot be decoded still returns `None`, because it
/// might BE the sought target and this parser cannot tell — while never
/// letting an unrelated row's unreadable bytes decide a DIFFERENT
/// target's verdict.
///
/// **The field-count check itself is scoped to a matching row.** Running
/// the SHAPE check — exactly three raw fields — on every row, before
/// TARGET is looked at, would let one unrelated row whose framing this
/// parser does not expect (too few fields, a stray fourth) return
/// `None` for the WHOLE table: the same "one odd row poisons the
/// verdict" coupling as above, for framing instead of decoding. So the
/// row's first field is taken as the candidate TARGET and decoded, and
/// a row that plainly names some OTHER mount is `continue`d past BEFORE
/// the field-count check ever runs on it — only a row whose TARGET
/// already matches is held to the exactly-three-fields rule. Every
/// strictness this parser applies is scoped to rows that could be the
/// target; a row for somebody else's mount cannot decide anything.
///
/// Pure, so it is tested directly against a captured findmnt-shaped
/// fixture on every platform this repo targets, even though the process
/// that produces its real input (`findmnt`) exists on only one of them.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from still_mounted_via_findmnt_with, itself reachable in \
                  production only from target_os = \"linux\"-gated cmd_umount_linux (it COMPILES \
                  everywhere; it is not cfg-gated) — this module's own tests call it directly \
                  against a captured findmnt-shaped fixture on every platform, needing no findmnt \
                  binary anywhere near it"
    )
)]
fn findmnt_rows_at_target(stdout: &[u8], target: &Path) -> Option<TargetRows> {
    let target_bytes = target.as_os_str().as_bytes();
    let mut any_gran = false;
    let mut any_configured = false;
    let mut any_non_gran = false;
    for line in stdout.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        // TARGET — the row's first field — is
        // decoded and compared BEFORE anything else about the row is
        // checked, INCLUDING its own field count. A row whose own
        // TARGET cannot be decoded might still BE our target, so that
        // failure keeps returning `None` for the whole table —
        // inconclusive, the fail-closed rule that also governs
        // decode order. But once TARGET decodes and plainly
        // names some OTHER mount, `continue` past it immediately: the
        // field-count check below never runs on it, so an unrelated
        // row's own unexpected framing (too few fields, a stray
        // fourth) cannot decide OUR target's verdict — the "one odd
        // row poisons the verdict" coupling, closed for framing as it
        // is for decoding. See this
        // function's own doc for the full rationale.
        let mut fields = line.split(|&b| b == b' ');
        let Some(t) = fields.next() else {
            // `line` was just checked non-empty, so `split` on it always
            // yields at least one item — kept as a real `None` return
            // rather than an `.unwrap()` this crate denies, not because
            // this arm is believed reachable.
            return None;
        };
        let t = findmnt_unescape(t)?;
        if t != target_bytes {
            continue;
        }
        // Column framing is decided HERE, only for a row whose TARGET
        // already matches — see this function's own doc for why a
        // decoded space can never disturb it, and for why EXACTLY three
        // fields total (the fourth `fields.next()` must be `None`) is
        // required rather than folding a fourth raw field into SOURCE.
        let (Some(fstype), Some(source), None) = (fields.next(), fields.next(), fields.next())
        else {
            return None;
        };
        let fstype = findmnt_unescape(fstype)?;
        let source = findmnt_unescape(source)?;
        if is_gran_source(&source) && is_fuse_family_fstype(&fstype) {
            any_configured |= source != b"gran";
            any_gran = true;
        } else {
            any_non_gran = true;
        }
    }
    Some(match (any_gran, any_non_gran) {
        (false, false) => TargetRows::Absent,
        (any_gran, true) => TargetRows::Mixed { any_gran },
        (true, false) if any_configured => TargetRows::ConfiguredGran,
        (true, false) => TargetRows::AllGran,
    })
}

/// The `findmnt` binaries [`still_mounted_via_findmnt`] may run, in
/// the order it tries them, as ABSOLUTE paths — never a bare name —
/// for the SAME reason `granary_fuse::detach_unmount`'s own
/// `FUSERMOUNT_CANDIDATES` is a fixed absolute list (that file's own
/// doc explains the same inherited-PATH risk). `gran umount` can run
/// as root (a root-owned systemd unit, or
/// a `sudo` invocation that keeps the caller's environment), and
/// `Command::new("findmnt")` resolves the name through the process's
/// INHERITED `PATH`. An attacker-writable directory early in that
/// `PATH` would let a forged `findmnt` decide this command's own
/// verification result on BOTH the pre-check and the
/// post-check — a forged "yes, gran is here" on the pre-check would
/// grant detach permission for a target that never earned it, and a
/// forged "no, nothing's here" on the post-check would report
/// `Clean` over a mount still fully attached.
const FINDMNT_CANDIDATES: &[&str] = &["/usr/bin/findmnt", "/bin/findmnt"];

/// A generous bound on `findmnt -rno TARGET,FSTYPE,SOURCE`'s whole-table
/// stdout. The same figure and the same reason as
/// `MOUNTINFO_MAX_BYTES` (Linux-only, so not linked here), which bounds
/// the identical data (this process's own mount table) read a
/// different way — through `/proc/self/mountinfo` directly rather than
/// through `findmnt`. Enforced by [`read_bounded`], which REFUSES
/// rather than silently truncating a real mount table that exceeds it,
/// exactly like its mountinfo-reading sibling.
const FINDMNT_STDOUT_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Pins this constant's own doc claim — "the same figure and the same
/// reason as `MOUNTINFO_MAX_BYTES`" — rather than leaving it an
/// assertion nothing checks: before this, raising `FINDMNT_STDOUT_MAX_
/// BYTES` to 40 MiB or lowering it to 400 KiB each left the suite
/// green, because the one test naming it passes the SAME constant to
/// both sides of its own comparison. `target_os = "linux"`-gated
/// because `MOUNTINFO_MAX_BYTES` is (`/proc/self/mountinfo` exists
/// nowhere else) — the honest cost of that gate is that the macOS dev
/// loop never evaluates this assertion at all; CI's Linux lane is what
/// would actually catch the two figures drifting apart.
#[cfg(target_os = "linux")]
const _: () = assert!(FINDMNT_STDOUT_MAX_BYTES == MOUNTINFO_MAX_BYTES);

/// `findmnt -rno TARGET,FSTYPE,SOURCE`'s raw exit status and stdout,
/// reduced to two outcomes (see [`classify_findmnt_exit`]): whole-table
/// mode has no conclusive "nothing matched" exit status.
///
/// Pure, so it is tested directly against synthetic exit-code/stdout
/// pairs on every platform, exactly like [`findmnt_rows_at_target`]
/// above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "produced only by classify_findmnt_exit and consumed only by \
                  still_mounted_via_findmnt_with, itself reachable only from \
                  target_os = \"linux\"-gated cmd_umount_linux — this module's own tests \
                  construct and match on it directly on every platform. classify_findmnt_exit \
                  is where both variants are built"
    )
)]
enum FindmntVerdict {
    /// Exit 0 with non-empty stdout — the caller should inspect stdout
    /// itself.
    Ran,
    /// Anything else — could not verify.
    Inconclusive,
}

/// A WHOLE-TABLE `findmnt` invocation (no `--target` filter)
/// treats only exit 0 with non-empty stdout as a completed listing.
/// Every other combination is inconclusive, so an empty-stdout error
/// cannot be mistaken for proof that the mount is absent.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from still_mounted_via_findmnt_with, itself reachable only from \
                  target_os = \"linux\"-gated cmd_umount_linux — this module's own tests call it \
                  directly with synthetic exit-code/stdout pairs on every platform"
    )
)]
fn classify_findmnt_exit(status_code: Option<i32>, stdout_is_empty: bool) -> FindmntVerdict {
    match status_code {
        Some(0) if !stdout_is_empty => FindmntVerdict::Ran,
        _ => FindmntVerdict::Inconclusive,
    }
}

/// The Linux-only half `findmnt_rows_at_target` cannot be: actually
/// running `findmnt` and reading its output.
///
/// Production always calls [`still_mounted_via_findmnt`], which passes
/// [`FINDMNT_CANDIDATES`] and [`FINDMNT_STDOUT_MAX_BYTES`]; both are
/// parameters here (mirroring `fusermount_lazy_unmount_with`'s own
/// shape) so this file's own tests can drive this with a fake helper
/// script and a small byte bound instead of requiring a real `findmnt`
/// binary and writing multiple real megabytes of fixture data to
/// exercise the stdout byte cap.
///
/// PRIVATE ON PURPOSE — same reasoning as `fusermount_lazy_unmount_with`:
/// a gate whose set the caller picks is not a gate.
///
/// **Piped, not `.output()`.** `.output()` buffers the
/// WHOLE table with no bound at all, twice per unmount (this and the
/// post-check). This spawns with
/// `stdin(Stdio::null())`, `stderr(Stdio::null())` (nothing here reads
/// `findmnt`'s stderr, so discarding it loses nothing),
/// and `stdout(Stdio::piped())`, then reads the `ChildStdout` through
/// [`read_bounded`] at `stdout_limit`.
///
/// **Read BEFORE `wait()`.** Waiting first would deadlock against a
/// child blocked writing into a full pipe once its buffer fills; the
/// read must drain the pipe first.
///
/// **The `ChildStdout` is passed BY VALUE into [`read_bounded`]**, so
/// the pipe closes as soon as the read ends, at the call site itself —
/// no code runs between `read_bounded` returning and the end of the
/// match arm below, so a `&mut` would close the fd at exactly the same
/// point and present the child an identical syscall sequence either
/// way; no observable difference is claimed for by-value here. The
/// shape is chosen because it makes the close's timing obvious to a
/// reader at the call site, not because a reference would behave
/// differently.
///
/// **Every successful spawn reaches `wait()`** — the cap-exceeded path,
/// a read error, and a missing stdout handle all `kill()` (its result
/// ignored: the child may already have exited) and then `wait()` before
/// returning the error. Rust does not reap a `Child` on `Drop`, and the
/// status is classified only after BOTH the bounded read and the wait
/// succeed.
///
/// **A byte cap is not a TIME bound.** A helper that emits little and
/// never exits still hangs here, exactly as an `.output()` call would:
/// this function has no time bound, and none is claimed for it.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from still_mounted_via_findmnt, itself reachable only from \
                  target_os = \"linux\"-gated cmd_umount_linux — this module's own tests drive \
                  it directly with a fake helper script on every platform, needing no findmnt \
                  binary anywhere near it"
    )
)]
fn still_mounted_via_findmnt_with(
    candidates: &[&str],
    mountpoint: &Path,
    stdout_limit: u64,
) -> std::io::Result<TargetRows> {
    // `symlink_metadata`, not `exists` — this crate's own clippy.toml
    // bans `Path::exists` (the extra fs rows check-fsguard-sites.sh
    // audits), and `symlink_metadata` is that ban list's own "safe
    // half" of the fs class (lstat-backed, never follows), the same
    // idiom `path_separation::refuse_if_dangling` uses for the identical
    // "does something exist here" question — needing no licence of its
    // own, unlike granary-fuse's own `fusermount_lazy_unmount_with` in
    // a sibling crate whose clippy.toml does not ban `exists` at all.
    let Some(binary) = candidates
        .iter()
        .map(Path::new)
        .find(|p| p.is_absolute() && std::fs::symlink_metadata(p).is_ok())
    else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "no findmnt helper found among the fixed absolute candidates {candidates:?}; \
                 PATH is deliberately not searched, because this command can run as root"
            ),
        ));
    };
    let mut child = std::process::Command::new(binary)
        .args(["-rno", "TARGET,FSTYPE,SOURCE"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()?;

    // Read BEFORE wait(): see this function's own doc — waiting first
    // would deadlock against a child blocked writing into a full pipe.
    let stdout_result = match child.stdout.take() {
        Some(stdout) => read_bounded(stdout, stdout_limit),
        None => Err(std::io::Error::other(
            "the findmnt child process had no stdout handle to read",
        )),
    };
    let stdout = match stdout_result {
        Ok(bytes) => bytes,
        Err(e) => {
            // Every successful spawn reaches wait() — Rust does not
            // reap a Child on Drop. kill()'s result is ignored: the
            // child may already have exited.
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    let status = child.wait()?;

    match classify_findmnt_exit(status.code(), stdout.is_empty()) {
        FindmntVerdict::Ran => findmnt_rows_at_target(&stdout, mountpoint).ok_or_else(|| {
            std::io::Error::other(
                "findmnt's output did not parse — a malformed row, or a field with an escape \
                 sequence this parser does not recognize — refusing rather than guessing",
            )
        }),
        FindmntVerdict::Inconclusive => Err(std::io::Error::other(format!(
            "findmnt exited with {:?} and {} bytes of stdout — could not verify",
            status.code(),
            stdout.len()
        ))),
    }
}

#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from cmd_umount_linux, itself target_os = \"linux\"-gated — this \
                  module's own tests drive still_mounted_via_findmnt_with directly (the \
                  production entry point adds nothing but the fixed candidate list and byte \
                  bound)"
    )
)]
pub(super) fn still_mounted_via_findmnt(mountpoint: &Path) -> std::io::Result<TargetRows> {
    still_mounted_via_findmnt_with(FINDMNT_CANDIDATES, mountpoint, FINDMNT_STDOUT_MAX_BYTES)
}
