// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Check the generated cache against the closure plan and record the checked
//! file contents for verification on the landed mount. Each narinfo needs a valid trusted
//! signature, and each uncompressed NAR must match the plan's hash and size.

use core::fmt;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, FileType};
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

use aws_lc_rs::digest::{Context, SHA256, digest};
use nix::errno::Errno;
use nix::fcntl::{self, OFlag};
use nix::sys::stat::Mode;
use nix::unistd::{self, UnlinkatFlags};

use super::MAX_DIAGNOSTICS;
use super::narinfo::{self, MAX_NARINFO_BYTES, TrustedPublicKey};
use super::path_info::ObjectInfo;
use super::plan::ClosurePlan;
use super::regular_file::open_regular;
use super::store_path::{HASH_LEN, STORE_DIR};

/// Name of the plan descriptor at the root of the binary cache.
pub const DESCRIPTOR_FILE: &str = "granary-closure.json";
const CACHE_INFO: &str = "nix-cache-info";

/// Counts and file contents for a validated release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseReport {
    /// Number of planned objects with validated narinfos.
    pub object_count: usize,
    /// Number of distinct uncompressed NAR files.
    pub nar_file_count: usize,
    files: Vec<CheckedFile>,
}

impl ReleaseReport {
    /// Every checked file, ordered by its cache-relative path.
    #[must_use]
    pub fn files(&self) -> &[CheckedFile] {
        &self.files
    }
}

/// The contents of a file read during the release check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedFile {
    /// Cache-relative path using slash separators.
    pub path: String,
    /// SHA-256 of the bytes read.
    pub sha256: [u8; 32],
    /// Length of the bytes read.
    pub len: u64,
}

/// One release problem, ordered by relative path and then by reason.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReleaseProblem {
    /// Offending entry relative to the release directory.
    pub path: PathBuf,
    /// What failed.
    pub reason: String,
}

/// The first release problems in order and the full problem count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseError {
    /// At most [`MAX_DIAGNOSTICS`] problems.
    pub problems: Vec<ReleaseProblem>,
    /// All problems found, including the ones not reported.
    pub total: usize,
}

impl fmt::Display for ReleaseError {
    #[expect(
        clippy::unnecessary_debug_formatting,
        reason = "escape arbitrary file names in diagnostics"
    )]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "release refused: {} problem(s)", self.total)?;
        for problem in &self.problems {
            write!(f, "; {:?}: {}", problem.path, problem.reason)?;
        }
        let omitted = self.total.saturating_sub(self.problems.len());
        if omitted > 0 {
            write!(f, "; {omitted} more not shown")?;
        }
        Ok(())
    }
}

impl core::error::Error for ReleaseError {}

/// Finish a cache that `nix copy` wrote, as the publisher finishes it
/// before checking it: remove the empty auxiliary `log` and `realisations`
/// directories a local cache initialization may create, then write the
/// plan's descriptor as a new file, never over an existing one.
///
/// The release directory is opened once, without following a symlink in
/// its final component however the path is spelled, and both steps act
/// relative to that handle, so nothing is removed or written through a
/// symlink or a directory swapped in after the open. A path with a `..`
/// component is finished by name instead, each step resolving the path,
/// because the publisher's library callers may spell their release
/// directory that way.
///
/// # Errors
/// The release directory is not a directory, a leftover directory is not
/// empty, or the descriptor already exists or cannot be written.
pub fn finish_nix_copy(release_dir: &Path, plan: &ClosurePlan) -> Result<(), String> {
    if has_parent_component(release_dir) {
        return finish_nix_copy_by_name(release_dir, plan);
    }
    let root = fcntl::open(
        &root_path(release_dir),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open release directory: {}", io::Error::from(e)))?;
    for name in ["log", "realisations"] {
        match unistd::unlinkat(&root, name, UnlinkatFlags::RemoveDir) {
            Ok(()) | Err(Errno::ENOENT) => {}
            Err(e) => {
                return Err(format!(
                    "remove empty Nix cache directory {name}: {}",
                    io::Error::from(e)
                ));
            }
        }
    }
    fcntl::openat(
        &root,
        DESCRIPTOR_FILE,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o666),
    )
    .map_err(io::Error::from)
    .and_then(|descriptor| File::from(descriptor).write_all(&plan.descriptor_bytes()))
    .map_err(|e| format!("write descriptor: {e}"))
}

/// The finishing step for a release path with a `..` component: each step
/// resolves the path by name.
fn finish_nix_copy_by_name(release: &Path, plan: &ClosurePlan) -> Result<(), String> {
    for name in ["log", "realisations"] {
        match fs::remove_dir(release.join(name)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("remove empty Nix cache directory {name}: {e}")),
        }
    }
    File::create_new(release.join(DESCRIPTOR_FILE))
        .and_then(|mut file| file.write_all(&plan.descriptor_bytes()))
        .map_err(|e| format!("write descriptor: {e}"))
}

/// Refuse a release root that [`check_release`] would refuse: anything but
/// a directory, with the same diagnostic. A symlink to a directory is
/// refused whether the path ends in the root's name, `/` or `/.`, except
/// for a path with a `..` component: `root_path` keeps that path as
/// given, so a `..` path ending in `/` or `/.` follows a final symlink.
/// The checker refuses `--cache` with a `..` component before it calls
/// this.
///
/// # Errors
/// The release root is not a directory or cannot be inspected.
pub fn check_release_root(release_dir: &Path) -> Result<(), ReleaseError> {
    let mut check = Check::new(release_dir);
    if check.root_is_directory() {
        Ok(())
    } else {
        Err(ReleaseError {
            problems: check.problems,
            total: check.total,
        })
    }
}

/// Whether `path` has a `..` component.
#[must_use]
pub fn has_parent_component(path: &Path) -> bool {
    path.components()
        .any(|component| component == Component::ParentDir)
}

/// The release root spelled without trailing slashes or `.` components,
/// so its final component names the root itself: `release/` and
/// `release/.` both become `release`, and a symlink there is inspected
/// rather than followed. A path with a `..` component is kept as given.
fn root_path(release_dir: &Path) -> PathBuf {
    if has_parent_component(release_dir) {
        release_dir.to_path_buf()
    } else {
        release_dir.components().collect()
    }
}

type Entries = BTreeMap<OsString, FileType>;
type NarFiles = BTreeMap<String, Option<([u8; 32], u64)>>;

struct Check {
    dir: PathBuf,
    /// The release path as the caller spelled it.
    given: PathBuf,
    total: usize,
    problems: Vec<ReleaseProblem>,
    checked: Vec<CheckedFile>,
}

/// Check a generated cache under a caller-controlled directory. Keep the
/// directory private and its contents unchanged through publication.
///
/// At least one Sig on each narinfo must verify with a trusted public key.
/// File hashes and lengths are computed from the bytes read during this
/// check and returned for comparison with the signed view.
///
/// # Errors
/// A missing, extra, unreadable or nonregular entry, or metadata or content
/// that differs from the plan or the supported cache schema.
pub fn check_release(
    release_dir: &Path,
    plan: &ClosurePlan,
    trusted_public_keys: &[TrustedPublicKey],
) -> Result<ReleaseReport, ReleaseError> {
    let mut check = Check::new(release_dir);
    if let Err(error) = TrustedPublicKey::validate_set(trusted_public_keys) {
        check.problem(".", error);
        return Err(ReleaseError {
            problems: check.problems,
            total: check.total,
        });
    }
    let mut root = check.root_entries();
    let mut files = check.nar_entries(&mut root);
    check.check_cache_info(&mut root);
    check.check_descriptor(&mut root, plan);

    let mut nars = NarFiles::new();
    for object in plan.objects() {
        check.check_object(
            &mut root,
            &mut files,
            &mut nars,
            object,
            trusted_public_keys,
        );
    }
    check.unexpected(Path::new(""), root);
    check.unexpected(Path::new("nar"), files);
    if check.total > 0 {
        return Err(ReleaseError {
            problems: check.problems,
            total: check.total,
        });
    }
    check.checked.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok(ReleaseReport {
        object_count: plan.objects().len(),
        nar_file_count: nars.len(),
        files: check.checked,
    })
}

impl Check {
    fn new(release_dir: &Path) -> Self {
        Self {
            dir: root_path(release_dir),
            given: release_dir.to_path_buf(),
            total: 0,
            problems: Vec::new(),
            checked: Vec::new(),
        }
    }

    fn problem(&mut self, path: impl Into<PathBuf>, reason: impl Into<String>) {
        self.total += 1;
        let problem = ReleaseProblem {
            path: path.into(),
            reason: reason.into(),
        };
        let index = self
            .problems
            .partition_point(|existing| existing <= &problem);
        if index < MAX_DIAGNOSTICS {
            self.problems.insert(index, problem);
            self.problems.truncate(MAX_DIAGNOSTICS);
        }
    }

    fn root_entries(&mut self) -> Entries {
        if self.root_is_directory() {
            self.entries(Path::new("."))
        } else {
            Entries::new()
        }
    }

    fn root_is_directory(&mut self) -> bool {
        let relative = Path::new(".");
        match fs::symlink_metadata(&self.dir) {
            Ok(meta) if meta.is_dir() => true,
            Ok(meta) => {
                // A root that is neither a directory nor a symlink, spelled
                // `file/` or `file/.`, is refused with the error that path
                // gives, as for any other path that cannot be inspected.
                let reason = match fs::symlink_metadata(&self.given) {
                    Err(error) if !meta.is_symlink() => error.to_string(),
                    _ => "expected a directory".to_owned(),
                };
                self.problem(relative, reason);
                false
            }
            Err(error) => {
                self.problem(relative, error.to_string());
                false
            }
        }
    }

    fn nar_entries(&mut self, root: &mut Entries) -> Entries {
        match root.remove(OsStr::new("nar")) {
            Some(kind) if kind.is_dir() => self.entries(Path::new("nar")),
            Some(_) => {
                self.problem("nar", "expected a directory");
                Entries::new()
            }
            None => {
                self.problem("nar", "missing directory");
                Entries::new()
            }
        }
    }

    fn entries(&mut self, relative: &Path) -> Entries {
        let mut files = Entries::new();
        let entries = match fs::read_dir(self.dir.join(relative)) {
            Ok(entries) => entries,
            Err(error) => {
                self.problem(relative, error.to_string());
                return files;
            }
        };
        for entry in entries {
            match entry {
                Ok(entry) => match entry.file_type() {
                    Ok(kind) => {
                        files.insert(entry.file_name(), kind);
                    }
                    Err(error) => self.problem(relative.join(entry.file_name()), error.to_string()),
                },
                Err(error) => self.problem(relative, error.to_string()),
            }
        }
        files
    }

    fn open(&mut self, entries: &mut Entries, directory: &Path, name: &str) -> Option<File> {
        let path = directory.join(name);
        match entries.remove(OsStr::new(name)) {
            Some(kind) if kind.is_file() => match open_regular(&self.dir.join(&path)) {
                Ok(Some(file)) => return Some(file),
                Ok(None) => self.problem(path, "expected a regular file"),
                Err(error) => self.problem(path, error.to_string()),
            },
            Some(_) => self.problem(path, "expected a regular file"),
            None => self.problem(path, "missing file"),
        }
        None
    }

    fn read(&mut self, root: &mut Entries, name: &str, max_bytes: usize) -> Option<Vec<u8>> {
        let file = self.open(root, Path::new(""), name)?;
        let mut bytes = Vec::new();
        match file.take(max_bytes as u64 + 1).read_to_end(&mut bytes) {
            Ok(_) if bytes.len() <= max_bytes => {
                let (sha256, len) = hash_bytes(&bytes);
                self.checked.push(CheckedFile {
                    path: name.to_owned(),
                    sha256,
                    len,
                });
                Some(bytes)
            }
            Ok(_) => {
                self.problem(name, format!("file exceeds {max_bytes} bytes"));
                None
            }
            Err(error) => {
                self.problem(name, error.to_string());
                None
            }
        }
    }

    fn check_cache_info(&mut self, root: &mut Entries) {
        if let Some(bytes) = self.read(root, CACHE_INFO, 4096)
            && !valid_cache_info(&bytes)
        {
            self.problem(CACHE_INFO, "invalid nix-cache-info");
        }
    }

    fn check_descriptor(&mut self, root: &mut Entries, plan: &ClosurePlan) {
        let expected = plan.descriptor_bytes();
        if let Some(bytes) = self.read(root, DESCRIPTOR_FILE, expected.len() + 1)
            && bytes != expected
        {
            self.problem(DESCRIPTOR_FILE, "descriptor bytes differ");
        }
    }

    fn check_object(
        &mut self,
        root: &mut Entries,
        files: &mut Entries,
        nars: &mut NarFiles,
        object: &ObjectInfo,
        trusted_public_keys: &[TrustedPublicKey],
    ) {
        let Some(hash) = object.name.as_str().get(..HASH_LEN) else {
            self.problem(object.name.as_str(), "missing store hash part");
            return;
        };
        let name = format!("{hash}.narinfo");
        let Some(bytes) = self.read(root, &name, MAX_NARINFO_BYTES) else {
            return;
        };
        let info = match narinfo::parse(&bytes) {
            Ok(info) => info,
            Err(error) => {
                self.problem(&name, error.to_string());
                return;
            }
        };
        for (matches, reason) in [
            (
                info.store_path == object.name,
                "StorePath differs from plan",
            ),
            (
                info.nar_hash == object.nar_hash,
                "NarHash differs from plan",
            ),
            (
                info.nar_size == object.nar_size,
                "NarSize differs from plan",
            ),
            (
                info.references == object.references,
                "References differ from plan",
            ),
            // Nix writes CA for content-addressed paths and omits it for
            // input-addressed paths. Its presence and value must agree.
            (
                info.content_address == object.content_address,
                "CA differs from plan",
            ),
            (
                info.has_trusted_signature(trusted_public_keys),
                "no valid trusted signature",
            ),
        ] {
            if !matches {
                self.problem(&name, reason);
            }
        }

        let content = *nars
            .entry(info.file_name.clone())
            .or_insert_with(|| self.read_nar(files, &info.file_name, object.nar_size));
        if let Some((digest, size)) = content {
            if info.file_size != size {
                self.problem(&name, "FileSize differs from NAR file");
            }
            if info.file_hash != digest {
                self.problem(&name, "FileHash differs from NAR file");
            }
        }
    }

    fn read_nar(
        &mut self,
        files: &mut Entries,
        name: &str,
        expected: u64,
    ) -> Option<([u8; 32], u64)> {
        let dir = Path::new("nar");
        let file = self.open(files, dir, name)?;
        match hash_reader(file, expected) {
            Ok(Some((sha256, len))) => {
                self.checked.push(CheckedFile {
                    path: format!("nar/{name}"),
                    sha256,
                    len,
                });
                Some((sha256, len))
            }
            Ok(None) => {
                self.problem(
                    dir.join(name),
                    format!("NAR file larger than planned ({expected} bytes)"),
                );
                None
            }
            Err(error) => {
                self.problem(dir.join(name), error.to_string());
                None
            }
        }
    }

    fn unexpected(&mut self, directory: &Path, files: Entries) {
        for name in files.into_keys() {
            self.problem(directory.join(name), "unexpected entry");
        }
    }
}

fn valid_cache_info(bytes: &[u8]) -> bool {
    let Ok(narinfo::Fields { values: fields, .. }) =
        narinfo::read_fields(bytes, &["StoreDir"], &["WantMassQuery", "Priority"])
    else {
        return false;
    };
    fields.get("StoreDir") == Some(&STORE_DIR)
        && fields
            .get("WantMassQuery")
            .is_none_or(|value| matches!(*value, "0" | "1"))
        && fields
            .get("Priority")
            .is_none_or(|value| value.parse::<i32>().is_ok())
}

pub(super) fn hash_bytes(bytes: &[u8]) -> ([u8; 32], u64) {
    let mut sha256 = [0; 32];
    sha256.copy_from_slice(digest(&SHA256, bytes).as_ref());
    (sha256, bytes.len() as u64)
}

/// Returns `None` as soon as the input exceeds `limit`.
pub(super) fn hash_reader(
    mut reader: impl io::Read,
    limit: u64,
) -> io::Result<Option<([u8; 32], u64)>> {
    let mut ctx = Context::new(&SHA256);
    let mut buffer = vec![0; 64 << 10];
    let mut size = 0;
    loop {
        let remaining = limit - size;
        // Request one extra byte so an exact-length input still checks for EOF.
        buffer.truncate(usize::try_from(remaining.saturating_add(1)).unwrap_or(usize::MAX));
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if read as u64 > remaining {
            return Ok(None);
        }
        let bytes = buffer
            .get(..read)
            .ok_or_else(|| io::Error::other("invalid read length"))?;
        ctx.update(bytes);
        size += read as u64;
    }
    let digest = ctx
        .finish()
        .as_ref()
        .try_into()
        .map_err(|_| io::Error::other("invalid SHA-256 length"))?;
    Ok(Some((digest, size)))
}

#[cfg(test)]
mod tests;
