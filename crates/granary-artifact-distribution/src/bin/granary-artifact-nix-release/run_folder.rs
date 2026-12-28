// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The output directory of a run and the state that a repeat reads from it.
//!
//! A run is `preparing` until its release was copied, checked and synced, and
//! `publishing` from just before the first `gran publish`. Without a state, the
//! run has not copied anything yet. A `report.json` ends the run.
//!
//! What a preparation or a verification writes is in an `attempt-` directory
//! with a new name. A repeat removes the directories of earlier attempts. A
//! `nix` or a mount that outlived its publisher can only use its own.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use granary_artifact_distribution::nix_release::gran_publish::{
    Replace, UNKNOWN_LANDING, shell_command,
};
use granary_artifact_distribution::nix_release::regular_file::open_regular;
use granary_artifact_distribution::{mount_at, mounted_below, read_one_past};
use granary_bench::nix_closure::path_info::MAX_ANSWER_BYTES;
use granary_client::{MARKER_NAME, is_store_marker};
use granary_core::encoding::{hex, parse_hex};
use granary_core::hash::GrainId;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

const FORMAT: u64 = 1;
const LOCK_FILE: &str = "lock";
pub(super) const STATE_FILE: &str = "run.json";
pub(super) const RECEIPT_FILE: &str = "report.json";
pub(super) const PUBLISH_STDOUT_FILE: &str = "publish.stdout";
const STORE_DIR: &str = "store";
const PATH_INFO_FILE: &str = "path-info.json";
const ATTEMPT_PREFIX: &str = "attempt-";
/// Enough for the state and the receipt of thousands of roots.
const STATE_LIMIT: u64 = 4 << 20;

/// How far a run came.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Step {
    /// Nothing was given to `gran publish`.
    Preparing,
    /// `gran publish` may have started.
    Publishing,
}

pub(super) const REPLACE_OPTION: &str = "--replace";
pub(super) const LEGACY_SERVER: &str = "legacy-server";
const DAMAGED_START: &str = "a damaged starting version";

/// The version that a release replaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    /// What the user typed: `--expect-root ID`, `--replace` or nothing.
    pub(super) given: Option<String>,
    /// The version it stands for: a root ID or `none`. `--replace` stands for
    /// no version until `gran newest` named one, and always without an
    /// authority.
    #[serde(serialize_with = "write_start", deserialize_with = "read_start")]
    pub(super) root: Replace,
}

impl Start {
    /// Whether the call had `--replace`, also after its version is known.
    pub(super) fn with_replace(&self) -> bool {
        self.given.as_deref() == Some(REPLACE_OPTION)
    }

    /// Whether a call with the options of `asked` continues the run of `self`,
    /// which goes through an authority. A call without an option takes the
    /// version of the run.
    fn is_continued_by(&self, asked: &Self) -> bool {
        match (self.with_replace(), asked.with_replace()) {
            (true, true) => true,
            (false, false) if asked.given.is_some() => self.root == asked.root,
            _ => asked.given.is_none(),
        }
    }

    /// The option and the version as a message shows them.
    fn shown(&self) -> String {
        match (self.with_replace(), self.root.to_expect_root()) {
            (true, Some(root)) => format!("{REPLACE_OPTION} of {root}"),
            (_, root) => root.unwrap_or_else(|| REPLACE_OPTION.into()),
        }
    }
}

fn write_start<S: Serializer>(root: &Replace, out: S) -> Result<S::Ok, S::Error> {
    root.to_expect_root().serialize(out)
}

fn read_start<'de, D: Deserializer<'de>>(from: D) -> Result<Replace, D::Error> {
    match Option::<String>::deserialize(from)? {
        Some(root) => {
            Replace::parse_expected(&root).map_err(|_| serde::de::Error::custom(DAMAGED_START))
        }
        None => Ok(Replace::Newest),
    }
}

/// What a repeat must have in common with the run it continues.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    pub(super) roots: BTreeSet<String>,
    pub(super) volume: String,
    pub(super) endpoint: String,
    pub(super) pins: BTreeSet<String>,
    pub(super) publish_mode: String,
    pub(super) credential_context: Option<String>,
    pub(super) signing_key: String,
    pub(super) publisher_keys: BTreeSet<String>,
    pub(super) trusted_public_keys: BTreeSet<String>,
    pub(super) start: Start,
}

impl Identity {
    /// Whether this saved run goes through an authority, but does not say which
    /// version it replaces. A run saves that version before anything is sent.
    fn lost_its_start(&self) -> bool {
        self.publish_mode != LEGACY_SERVER && self.start.root == Replace::Newest
    }

    /// Whether the run may go on with the starting version of the call `asked`.
    fn has_start_of(&self, asked: &Self) -> bool {
        if self.publish_mode == LEGACY_SERVER {
            // `--replace` stands for no version here. So a repeat without it
            // must not go on, because it asks for an empty volume.
            return self.start.root == asked.start.root;
        }
        self.start.is_continued_by(&asked.start)
    }

    /// Compare this saved run with the run that a call asks for.
    ///
    /// # Errors
    /// Names each value that differs, with both sides.
    fn require_same(&self, asked: &Self) -> Result<(), String> {
        let differences: Vec<String> = [
            difference("closure (--root)", &self.roots, &asked.roots),
            difference("--volume", &*self.volume, &*asked.volume),
            difference("--endpoint", &*self.endpoint, &*asked.endpoint),
            difference("--pin", &self.pins, &asked.pins),
            difference("--publish-mode", &*self.publish_mode, &*asked.publish_mode),
            difference(
                "--credential-context",
                self.credential_context.as_deref().unwrap_or_default(),
                asked.credential_context.as_deref().unwrap_or_default(),
            ),
            difference(
                "public key of --key-seed",
                &*self.signing_key,
                &*asked.signing_key,
            ),
            difference(
                "--publisher-key",
                &self.publisher_keys,
                &asked.publisher_keys,
            ),
            difference(
                "--trusted-public-key",
                &self.trusted_public_keys,
                &asked.trusted_public_keys,
            ),
            (!self.has_start_of(asked))
                .then(|| {
                    difference(
                        "starting version (--expect-root or --replace)",
                        &self.start.shown(),
                        &asked.start.shown(),
                    )
                })
                .flatten(),
        ]
        .into_iter()
        .flatten()
        .collect();
        if differences.is_empty() {
            Ok(())
        } else {
            Err(differences.join(", and "))
        }
    }
}

fn difference<T: PartialEq + fmt::Debug + ?Sized>(
    name: &str,
    saved: &T,
    asked: &T,
) -> Option<String> {
    (saved != asked)
        .then(|| format!("another {name}: it has {saved:?}, and this call has {asked:?}"))
}

/// The content of `run.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunState {
    format: u64,
    pub(super) step: Step,
    /// The descriptor covers all store paths of the closure and their hashes.
    #[serde(serialize_with = "write_grain", deserialize_with = "read_grain")]
    pub(super) descriptor_id: GrainId,
    /// The one publication of this run, once `gran` named it.
    #[serde(serialize_with = "write_id", deserialize_with = "read_id")]
    pub(super) publication_id: Option<[u8; 16]>,
    pub(super) run: Identity,
}

fn write_grain<S: Serializer>(value: &GrainId, out: S) -> Result<S::Ok, S::Error> {
    out.collect_str(value)
}

/// Reads a content ID as `Display` writes it.
pub(super) fn read_grain<'de, D: Deserializer<'de>>(from: D) -> Result<GrainId, D::Error> {
    let text = String::deserialize(from)?;
    text.parse()
        .map_err(|_| serde::de::Error::custom("a damaged content ID"))
}

#[expect(clippy::ref_option, reason = "serde passes a reference to the field")]
fn write_id<S: Serializer>(id: &Option<[u8; 16]>, out: S) -> Result<S::Ok, S::Error> {
    id.map(|id| hex(&id)).serialize(out)
}

/// Reads an ID or `null`. A missing ID is an error, not `null`.
pub(super) fn read_id<'de, D: Deserializer<'de>>(from: D) -> Result<Option<[u8; 16]>, D::Error> {
    let id = Option::<String>::deserialize(from)?;
    id.map(|id| parse_hex(&id))
        .transpose()
        .map_err(|_| serde::de::Error::custom("a damaged publication ID"))
}

impl RunState {
    pub(super) fn preparing(descriptor_id: GrainId, run: Identity) -> Self {
        Self {
            format: FORMAT,
            step: Step::Preparing,
            descriptor_id,
            publication_id: None,
            run,
        }
    }
}

/// A locked output directory.
#[derive(Debug)]
pub(super) struct RunFolder {
    path: PathBuf,
    _lock: File,
}

impl RunFolder {
    /// Create the output directory or open the one of an earlier call, and
    /// lock it.
    ///
    /// The verifier and the clean-up address the output tree by path, so the
    /// stated threat model (a hostile process with the publisher's own UID is
    /// out of scope) holds only if no other user can rename the directory or
    /// an ancestor. The parent is canonicalized first and every directory from
    /// it up to `/` must be owned by this effective UID or root and must not be
    /// group- or world-writable unless sticky, as `/tmp` is. The directory must
    /// be a directory of this effective UID that nobody else can use; the
    /// canonical path is used from then on, so a symlink in the argument cannot
    /// redirect later steps. This assumes local Linux filesystems in one mount
    /// namespace and does not inspect POSIX ACLs beyond the group mode bits or
    /// the provenance of bind mounts.
    ///
    /// # Errors
    /// The directory is not protected, has files that no run left there, or
    /// another call holds it.
    pub(super) fn open(requested: &Path) -> Result<Self, String> {
        let name = requested
            .file_name()
            .ok_or("--output-dir must end in a directory name")?;
        let parent = match requested.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let parent = fs::canonicalize(parent).map_err(|e| format!("resolve output parent: {e}"))?;
        let user = nix::unistd::geteuid().as_raw();
        check_protected_ancestors(&parent, user)?;
        let path = parent.join(name);
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
                return Err(format!("create output directory: {e}"));
            }
            _ => {}
        }
        require_private(&path).map_err(|e| format!("{e}. Give a new --output-dir"))?;
        // This comes before this call makes the lock file. After that, the file
        // does not show whose directory it is.
        require_directory_of_a_run(&path)?;
        // An earlier call can have stopped before it synced the new entry.
        super::sync_output_directory(&parent).map_err(|e| format!("sync output parent: {e}"))?;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path.join(LOCK_FILE))
            .map_err(|e| format!("open {LOCK_FILE}: {e}"))?;
        let meta = lock
            .metadata()
            .map_err(|e| format!("inspect {LOCK_FILE}: {e}"))?;
        if !meta.is_file() || meta.uid() != user {
            return Err(format!("{LOCK_FILE} must be a regular file of this user"));
        }
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(format!(
                    "another call works in {}. Repeat this command when that call has ended",
                    path.display()
                ));
            }
            Err(TryLockError::Error(e)) => return Err(format!("lock {LOCK_FILE}: {e}")),
        }
        let folder = Self { path, _lock: lock };
        // A power cut must not keep another file of this run and lose the lock
        // file, because a repeat then refuses the directory.
        folder.sync(LOCK_FILE)?;
        Ok(folder)
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// Read the receipt, if there is one.
    pub(super) fn receipt(&self) -> Result<Option<Vec<u8>>, String> {
        self.read(RECEIPT_FILE, STATE_LIMIT)
    }

    /// Read the state of an earlier call and require that it is for `run`.
    ///
    /// # Errors
    /// The state cannot be used, or belongs to another run.
    pub(super) fn state(&self, run: &Identity) -> Result<Option<RunState>, String> {
        let Some(bytes) = self
            .read(STATE_FILE, STATE_LIMIT)
            .map_err(|e| format!("{e}. Nothing was changed"))?
        else {
            require_directory_of_a_run(&self.path)?;
            return Ok(None);
        };
        let state = serde_json::from_slice(&bytes)
            .map_err(|e| e.to_string())
            .and_then(|state: RunState| match state.format {
                FORMAT if state.run.lost_its_start() => Err(DAMAGED_START.into()),
                FORMAT => Ok(state),
                other => Err(format!("format {other}")),
            })
            .map_err(|error| {
                format!(
                    "this version of the tool cannot read {}: {error}. Nothing was changed. If \
                     another version wrote it, repeat the command with that version. If the file \
                     is damaged, this run cannot be continued. {UNKNOWN_LANDING}",
                    self.path.join(STATE_FILE).display()
                )
            })?;
        state.run.require_same(run).map_err(|difference| {
            format!(
                "{} belongs to a run with {difference}. Nothing was changed. Repeat the command \
                 of that run, or give a new --output-dir for this one",
                self.path.display()
            )
        })?;
        Ok(Some(state))
    }

    pub(super) fn save(&self, state: &RunState) -> Result<(), String> {
        serde_json::to_vec_pretty(state)
            .map_err(io::Error::from)
            .and_then(|bytes| self.write(STATE_FILE, &bytes))
            .map_err(|e| format!("save {STATE_FILE}: {e}"))
    }

    pub(super) fn save_path_info(&self, answer: &[u8]) -> Result<(), String> {
        self.write(PATH_INFO_FILE, answer)
            .map_err(|e| format!("save {PATH_INFO_FILE}: {e}"))
    }

    pub(super) fn path_info(&self) -> Result<Vec<u8>, String> {
        self.read(PATH_INFO_FILE, MAX_ANSWER_BYTES as u64)?
            .ok_or_else(|| format!("{PATH_INFO_FILE} is missing"))
    }

    /// Read a file of this run, if it exists.
    ///
    /// # Errors
    /// It is not a regular file, is too large or cannot be read.
    fn read(&self, name: &str, limit: u64) -> Result<Option<Vec<u8>>, String> {
        let read = || -> io::Result<Vec<u8>> {
            let file = open_regular(&self.path.join(name))?
                .ok_or_else(|| io::Error::other("not a regular file"))?;
            let bytes = read_one_past(file, limit)?;
            if bytes.len() as u64 > limit {
                return Err(io::Error::other(format!("larger than {limit} bytes")));
            }
            Ok(bytes)
        };
        match read() {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("read {name}: {e}")),
        }
    }

    /// Make a file that another call left as durable as one that this call
    /// wrote. That call can have stopped before it synced the directory.
    pub(super) fn sync(&self, name: &str) -> Result<(), String> {
        open_regular(&self.path.join(name))
            .and_then(|file| file.ok_or_else(|| io::Error::other("not a regular file")))
            .and_then(|file| file.sync_all())
            .and_then(|()| super::sync_output_directory(&self.path))
            .map_err(|e| format!("sync {name}: {e}. Repeat the same command"))
    }

    /// Replace a private file so that a stop leaves the old or the new one.
    pub(super) fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let temp = self.path.join(format!("{name}.tmp"));
        let mut file = create_private_file(&temp)?;
        #[cfg(test)]
        super::tests::pass_kill_point();
        file.write_all(bytes)?;
        #[cfg(test)]
        super::tests::before_receipt_sync(&temp)?;
        file.sync_all()?;
        fs::rename(&temp, self.path.join(name))?;
        super::sync_output_directory(&self.path)
    }

    /// Create the directory of a new attempt.
    pub(super) fn new_attempt(&self) -> Result<PathBuf, String> {
        #[cfg(test)]
        super::tests::before_receipt_sync(Path::new(ATTEMPT_PREFIX)).map_err(|e| e.to_string())?;
        nix::unistd::mkdtemp(&self.path.join(format!("{ATTEMPT_PREFIX}XXXXXX")))
            .map_err(|e| format!("create attempt directory: {}", io::Error::from(e)))
    }

    /// Remove the directories of all attempts. A link is removed, not followed.
    /// After a stop, the next call finds what is left by the same names.
    ///
    /// # Errors
    /// Something is still mounted in an attempt, or its files cannot be removed.
    pub(super) fn remove_attempts(&self, gran: &Path) -> Result<(), String> {
        let names = names(&self.path)?;
        let attempts = || {
            names
                .iter()
                .filter(|name| name.starts_with(ATTEMPT_PREFIX))
                .map(|name| self.path.join(name))
        };
        if let Some(table) = mount_table().map_err(|e| format!("read mounts: {e}"))? {
            for attempt in attempts() {
                let mount = mounted_below(&table, &attempt);
                if let Some(mount) = mount.map_err(|e| format!("read mounts: {e}"))? {
                    return Err(still_mounted(&table, &mount, gran));
                }
            }
        }
        for attempt in attempts() {
            #[cfg(test)]
            super::tests::pass_kill_point();
            fs::remove_dir_all(&attempt).map_err(|e| {
                format!(
                    "remove {}: {e}. A nix of an earlier call may still write there. Repeat this \
                     command when it has ended",
                    attempt.display()
                )
            })?;
        }
        Ok(())
    }

    /// Move the checked release of an attempt to its final path. The release
    /// of an attempt that stopped just after this step was never published.
    pub(super) fn take_release(&self, checked: &Path, release: &Path) -> Result<(), String> {
        let take = || {
            sync_tree(checked)?;
            match fs::remove_dir_all(release) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            #[cfg(test)]
            super::tests::pass_kill_point();
            fs::rename(checked, release)?;
            super::sync_output_directory(&self.path)
        };
        take().map_err(|e| format!("keep the checked release: {e}"))
    }

    /// Make the empty store before anything says that `gran` may use it.
    pub(super) fn create_store(&self, store: &Path) -> Result<(), String> {
        match fs::DirBuilder::new().mode(0o700).create(store) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
            _ => super::sync_output_directory(&self.path),
        }
        .map_err(|e| format!("create the store: {e}"))?;
        require_private(store)
    }
}

/// Refuse a directory that has no state and was not made by a run.
///
/// The lock file is the first one of a run. Without a state, only the first
/// steps of a run can have left more files.
fn require_directory_of_a_run(path: &Path) -> Result<(), String> {
    let names = names(path)?;
    // Another call can make its lock file and more while the names are read, so
    // this comes second.
    let locked = fs::symlink_metadata(path.join(LOCK_FILE)).is_ok();
    if names.iter().any(|name| name == STATE_FILE) {
        return Ok(());
    }
    let foreign = names.iter().find(|name| {
        let first_steps = [LOCK_FILE, "run.json.tmp"].contains(&name.as_str())
            || name.starts_with(ATTEMPT_PREFIX);
        !(locked && first_steps)
    });
    let Some(name) = foreign else {
        return Ok(());
    };
    let submitted = names
        .iter()
        .any(|name| [STORE_DIR, PUBLISH_STDOUT_FILE].contains(&name.as_str()));
    let next = if submitted {
        UNKNOWN_LANDING
    } else {
        "Give a new --output-dir"
    };
    Err(format!(
        "{} has {name:?}, but no {STATE_FILE}, so it is not the directory of a run that can be \
         continued. {next}",
        path.display()
    ))
}

fn names(path: &Path) -> Result<Vec<String>, String> {
    let names = || -> io::Result<Vec<String>> {
        fs::read_dir(path)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect()
    };
    names().map_err(|e| format!("read output directory: {e}"))
}

/// Say how to remove the mount that keeps a repeat from its clean-up.
#[expect(
    clippy::unnecessary_debug_formatting,
    reason = "a path that is not UTF-8, or has a line break, stays readable"
)]
fn still_mounted(table: &[u8], mount: &Path, gran: &Path) -> String {
    let unknown = match mount_at(table, mount) {
        Ok(Some(_)) => None,
        Ok(None) => Some(", and it is not one of GranaryFS".into()),
        Err(error) => Some(format!(": {error}")),
    };
    if let Some(reason) = unknown {
        return format!(
            "{mount:?} is still mounted{reason}. Nothing was changed. Unmount it, then repeat the \
             same command"
        );
    }
    let command = ["umount".into(), mount.as_os_str().to_owned()];
    let command = shell_command(gran, &command).map_or_else(
        || format!("run {gran:?} with umount and the path {mount:?}. "),
        |command| format!("run:\n  {command}\n"),
    );
    format!(
        "the mount of an earlier call is still there. Nothing was changed. To unmount it, \
         {command}Then repeat the same command"
    )
}

/// Require the store that `gran` used for the publication `known`.
///
/// Without a known publication an empty store is normal, because `gran`
/// may never have started.
pub(super) fn require_store(store: &Path, known: bool) -> Result<(), String> {
    require_private(store)?;
    if known && !is_store_marker(&store.join(MARKER_NAME)) {
        return Err(format!(
            "{} has no store of gran, but gran named a publication there",
            store.display()
        ));
    }
    Ok(())
}

/// The mount table, or `None` on a system that has no pinned mount to leave
/// behind.
fn mount_table() -> io::Result<Option<Vec<u8>>> {
    #[cfg(test)]
    if let Some(table) = super::tests::MOUNT_TABLE.take() {
        return Ok(Some(table));
    }
    if cfg!(target_os = "linux") {
        fs::read("/proc/self/mountinfo").map(Some)
    } else {
        Ok(None)
    }
}

/// Refuse `path` unless it is a directory of this user that nobody else can
/// use.
fn require_private(path: &Path) -> Result<(), String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("inspect {}: {e}", path.display()))?;
    let user = nix::unistd::geteuid().as_raw();
    if !meta.is_dir() || meta.uid() != user || meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{} must be a directory of this user with mode 0700, and not a link",
            path.display()
        ));
    }
    Ok(())
}

/// Create or replace a file that only this user can read.
pub(super) fn create_private_file(path: &Path) -> io::Result<File> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Sync every file and directory below `path`, then `path` itself.
fn sync_tree(path: &Path) -> io::Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_tree(&entry.path())?;
        } else {
            File::open(entry.path())?.sync_all()?;
        }
    }
    super::sync_output_directory(path)
}

/// Refuse `dir` or any of its ancestors that another user could rename
/// entries in: owned by neither `publisher` nor root, or group- or
/// world-writable without the sticky bit.
fn check_protected_ancestors(dir: &Path, publisher: u32) -> Result<(), String> {
    let mut current = Some(dir);
    while let Some(dir) = current {
        let meta =
            fs::symlink_metadata(dir).map_err(|e| format!("inspect {}: {e}", dir.display()))?;
        let owner_ok = meta.uid() == publisher || meta.uid() == 0;
        let others_can_rename = meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0;
        if !meta.is_dir() || !owner_ok || others_can_rename {
            return Err(format!(
                "output directory ancestor {} must be owned by this user or root and not \
                 writable by others unless sticky",
                dir.display()
            ));
        }
        current = dir.parent();
    }
    Ok(())
}
